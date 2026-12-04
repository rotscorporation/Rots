use rots_crypto_hash::{hash512, Hash512};
use rots_tx::{OutPoint, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{AccountEntry, AccountLedgerState, UtxoEntry, UtxoError, UtxoSet};

#[test]
fn test_account_entry_binary_serialization() {
    let balance = Amount::from_allianz(123_456_789_012_345_678);
    let nonce = 42u64;
    let height = BlockHeight::new(100_000);

    let entry = AccountEntry::new(balance, nonce, height);
    let bytes = entry.to_bytes();
    assert_eq!(bytes.len(), AccountEntry::SERIALIZED_SIZE);

    let restored = AccountEntry::from_bytes(&bytes).expect("Debe deserializar correctamente");
    assert_eq!(entry, restored);
    assert_eq!(restored.balance, balance);
    assert_eq!(restored.sequence_nonce, nonce);
    assert_eq!(restored.last_updated_height, height);
}

#[test]
fn test_account_credit_and_o1_lookup() {
    let mut state = AccountLedgerState::new();
    let addr1 = hash512(b"wallet_alice");
    let addr2 = hash512(b"wallet_bob");

    assert_eq!(state.get_balance(&addr1), Amount::ZERO);
    assert_eq!(state.get_nonce(&addr1), 0);
    assert_eq!(state.account_count(), 0);

    let amount1 = Amount::from_tokens(100).unwrap();
    state
        .credit(&addr1, amount1, BlockHeight::new(10))
        .expect("Crédito exitoso");

    assert_eq!(state.get_balance(&addr1), amount1);
    assert_eq!(state.get_nonce(&addr1), 0);
    assert_eq!(state.get_last_updated_height(&addr1), Some(BlockHeight::new(10)));
    assert_eq!(state.total_balance(), amount1);
    assert_eq!(state.account_count(), 1);

    // Segundo crédito a la misma cuenta
    let amount2 = Amount::from_tokens(50).unwrap();
    state
        .credit(&addr1, amount2, BlockHeight::new(15))
        .expect("Segundo crédito exitoso");

    let expected_total = Amount::from_tokens(150).unwrap();
    assert_eq!(state.get_balance(&addr1), expected_total);
    assert_eq!(state.get_last_updated_height(&addr1), Some(BlockHeight::new(15)));
    assert_eq!(state.total_balance(), expected_total);
    assert_eq!(state.account_count(), 1);

    // Cuenta 2 no afectada
    assert_eq!(state.get_balance(&addr2), Amount::ZERO);
}

#[test]
fn test_account_debit_and_nonce_anti_replay() {
    let mut state = AccountLedgerState::new();
    let alice = hash512(b"alice");
    state
        .credit(&alice, Amount::from_tokens(100).unwrap(), BlockHeight::new(1))
        .unwrap();

    // Intento de débito con nonce erróneo (esperado 0, pasado 1)
    let err_nonce = state.debit(
        &alice,
        Amount::from_tokens(10).unwrap(),
        1,
        BlockHeight::new(2),
    );
    assert!(matches!(
        err_nonce,
        Err(UtxoError::InvalidAccountNonce {
            expected: 0,
            received: 1
        })
    ));

    // Intento de débito con saldo insuficiente
    let err_funds = state.debit(
        &alice,
        Amount::from_tokens(500).unwrap(),
        0,
        BlockHeight::new(2),
    );
    assert!(matches!(
        err_funds,
        Err(UtxoError::InsufficientAccountBalance { .. })
    ));

    // Débito exitoso
    state
        .debit(
            &alice,
            Amount::from_tokens(40).unwrap(),
            0,
            BlockHeight::new(3),
        )
        .expect("Débito válido");

    assert_eq!(state.get_balance(&alice), Amount::from_tokens(60).unwrap());
    assert_eq!(state.get_nonce(&alice), 1);
    assert_eq!(state.get_last_updated_height(&alice), Some(BlockHeight::new(3)));
}

#[test]
fn test_atomic_transfer_between_accounts() {
    let mut state = AccountLedgerState::new();
    let alice = hash512(b"alice");
    let bob = hash512(b"bob");

    state
        .credit(&alice, Amount::from_tokens(100).unwrap(), BlockHeight::new(1))
        .unwrap();

    let transfer_amount = Amount::from_tokens(30).unwrap();
    let fee = Amount::from_tokens(1).unwrap();

    state
        .apply_transfer(&alice, &bob, transfer_amount, fee, 0, BlockHeight::new(2))
        .expect("Transferencia exitosa");

    // Alice: 100 - (30 + 1) = 69 tokens
    assert_eq!(state.get_balance(&alice), Amount::from_tokens(69).unwrap());
    assert_eq!(state.get_nonce(&alice), 1);

    // Bob: 30 tokens, nonce 0
    assert_eq!(state.get_balance(&bob), transfer_amount);
    assert_eq!(state.get_nonce(&bob), 0);

    // Total balance consolidado se reduce por el fee
    let expected_total = Amount::from_tokens(99).unwrap();
    assert_eq!(state.total_balance(), expected_total);
}

#[test]
fn test_consolidate_from_utxo_set() {
    let mut utxo_set = UtxoSet::new();
    let alice = hash512(b"alice");
    let bob = hash512(b"bob");

    // 2 UTXOs para Alice
    utxo_set.insert(
        OutPoint::new(hash512(b"tx1"), 0),
        UtxoEntry::new_regular(
            TxOutput::new(Amount::from_tokens(40).unwrap(), alice),
            BlockHeight::new(10),
        ),
    );
    utxo_set.insert(
        OutPoint::new(hash512(b"tx2"), 0),
        UtxoEntry::new_regular(
            TxOutput::new(Amount::from_tokens(60).unwrap(), alice),
            BlockHeight::new(20),
        ),
    );

    // 1 UTXO para Bob
    utxo_set.insert(
        OutPoint::new(hash512(b"tx3"), 0),
        UtxoEntry::new_regular(
            TxOutput::new(Amount::from_tokens(25).unwrap(), bob),
            BlockHeight::new(15),
        ),
    );

    let mut state = AccountLedgerState::new();
    state.consolidate_from_utxo_set(&utxo_set, BlockHeight::new(25));

    assert_eq!(state.account_count(), 2);
    assert_eq!(state.get_balance(&alice), Amount::from_tokens(100).unwrap());
    assert_eq!(state.get_balance(&bob), Amount::from_tokens(25).unwrap());
    assert_eq!(state.total_balance(), Amount::from_tokens(125).unwrap());
    assert_eq!(state.get_last_updated_height(&alice), Some(BlockHeight::new(20)));
    assert_eq!(state.get_last_updated_height(&bob), Some(BlockHeight::new(15)));
    assert_eq!(state.last_height(), BlockHeight::new(25));
}

#[test]
fn test_state_root_deterministic_ordering() {
    let mut state1 = AccountLedgerState::new();
    let mut state2 = AccountLedgerState::new();

    let addr_a = hash512(b"a");
    let addr_b = hash512(b"b");
    let addr_c = hash512(b"c");

    // Inserción en orden A, B, C
    state1.credit(&addr_a, Amount::from_tokens(10).unwrap(), BlockHeight::new(1)).unwrap();
    state1.credit(&addr_b, Amount::from_tokens(20).unwrap(), BlockHeight::new(2)).unwrap();
    state1.credit(&addr_c, Amount::from_tokens(30).unwrap(), BlockHeight::new(3)).unwrap();

    // Inserción en orden C, A, B
    state2.credit(&addr_c, Amount::from_tokens(30).unwrap(), BlockHeight::new(3)).unwrap();
    state2.credit(&addr_a, Amount::from_tokens(10).unwrap(), BlockHeight::new(1)).unwrap();
    state2.credit(&addr_b, Amount::from_tokens(20).unwrap(), BlockHeight::new(2)).unwrap();

    let root1 = state1.compute_state_root();
    let root2 = state2.compute_state_root();

    assert_ne!(root1, Hash512::ZERO);
    assert_eq!(root1, root2, "El State Root debe ser determinista independientemente del orden de inserción");
}
