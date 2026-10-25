use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_pqc::{
    Falcon1024KeyPair, HybridKeyPair, MlDsa87KeyPair,
};
use rots_monetary::BlockRewardCalculator;
use rots_tx::{CoinbaseBuilder, OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{BlockApplicator, UtxoEntry, UtxoError, UtxoSet};

#[test]
fn test_utxo_lifecycle_with_pqc_signatures() {
    let mut utxo_set = UtxoSet::new();

    // 1. Claves post-cuánticas de los participantes
    let alice_kp = MlDsa87KeyPair::generate().unwrap();
    let bob_kp = Falcon1024KeyPair::generate().unwrap();
    let charlie_kp = HybridKeyPair::generate().unwrap();

    let alice_addr = hash512(alice_kp.public_key().as_bytes());
    let bob_addr = hash512(bob_kp.public_key().as_bytes());
    let charlie_addr = hash512(&charlie_kp.public_key().to_bytes());

    // 2. Fondeo inicial de Alice (UTXO preexistente regular)
    let genesis_txid = hash512(b"genesis_tx");
    let alice_outpoint = OutPoint::new(genesis_txid, 0);
    let alice_amount = Amount::from_tokens(100).unwrap();

    utxo_set.insert(
        alice_outpoint,
        UtxoEntry::new_regular(TxOutput::new(alice_amount, alice_addr), BlockHeight::new(0)),
    );

    assert_eq!(utxo_set.len(), 1);
    assert_eq!(utxo_set.total_circulating_supply(), alice_amount);

    // 3. Alice envía 60 tokens a Bob (comisión 1 token, cambio 39 tokens a sí misma) con firma ML-DSA-87
    let bob_amount = Amount::from_tokens(60).unwrap();
    let change_amount = Amount::from_tokens(39).unwrap();
    let fee_expected = Amount::from_tokens(1).unwrap();

    let mut tx1 = Transaction::new(
        1,
        vec![TxInput::new(alice_outpoint, vec![], alice_kp.public_key().as_bytes().to_vec())],
        vec![
            TxOutput::new(bob_amount, bob_addr),
            TxOutput::new(change_amount, alice_addr),
        ],
        BlockHeight::new(0),
    )
    .unwrap();

    // Alice firma la transacción
    let sighash1 = tx1.sighash(0).unwrap();
    let alice_sig = alice_kp.sign(sighash1.as_bytes()).unwrap();
    tx1.inputs[0].signature = alice_sig.as_bytes().to_vec();

    // Aplicar tx1
    let fee1 = utxo_set.apply_transaction(&tx1, BlockHeight::new(1)).unwrap();
    assert_eq!(fee1, fee_expected);
    assert!(!utxo_set.contains(&alice_outpoint), "El UTXO de Alice debe estar consumido");

    let bob_outpoint = OutPoint::new(tx1.tx_id(), 0);
    assert!(utxo_set.contains(&bob_outpoint), "El UTXO de Bob debe existir");

    // 4. Bob envía sus 60 tokens a Charlie (comisión 2 tokens, envío 58 tokens) con firma Falcon-1024
    let charlie_amount = Amount::from_tokens(58).unwrap();
    let fee2_expected = Amount::from_tokens(2).unwrap();

    let mut tx2 = Transaction::new(
        1,
        vec![TxInput::new(bob_outpoint, vec![], bob_kp.public_key().as_bytes().to_vec())],
        vec![TxOutput::new(charlie_amount, charlie_addr)],
        BlockHeight::new(0),
    )
    .unwrap();

    // Bob firma con Falcon-1024
    let sighash2 = tx2.sighash(0).unwrap();
    let bob_sig = bob_kp.sign(sighash2.as_bytes()).unwrap();
    tx2.inputs[0].signature = bob_sig.as_bytes().to_vec();

    let fee2 = utxo_set.apply_transaction(&tx2, BlockHeight::new(2)).unwrap();
    assert_eq!(fee2, fee2_expected);
    assert!(!utxo_set.contains(&bob_outpoint));

    let charlie_outpoint = OutPoint::new(tx2.tx_id(), 0);
    assert!(utxo_set.contains(&charlie_outpoint));

    // 5. Charlie gasta con firma Híbrida hacia Alice (55 tokens a Alice, 3 de fee)
    let final_alice_amount = Amount::from_tokens(55).unwrap();
    let mut tx3 = Transaction::new(
        1,
        vec![TxInput::new(charlie_outpoint, vec![], charlie_kp.public_key().to_bytes())],
        vec![TxOutput::new(final_alice_amount, alice_addr)],
        BlockHeight::new(0),
    )
    .unwrap();

    let sighash3 = tx3.sighash(0).unwrap();
    let charlie_sig = charlie_kp.sign(sighash3.as_bytes()).unwrap();
    tx3.inputs[0].signature = charlie_sig.to_bytes();

    let fee3 = utxo_set.apply_transaction(&tx3, BlockHeight::new(3)).unwrap();
    assert_eq!(fee3, Amount::from_tokens(3).unwrap());
}

#[test]
fn test_double_spend_rejection() {
    let mut utxo_set = UtxoSet::new();
    let kp = MlDsa87KeyPair::generate().unwrap();
    let addr = hash512(kp.public_key().as_bytes());

    let outpoint = OutPoint::new(hash512(b"tx_base"), 0);
    utxo_set.insert(
        outpoint,
        UtxoEntry::new_regular(TxOutput::new(Amount::from_tokens(10).unwrap(), addr), BlockHeight::new(0)),
    );

    // Intento de gastar dos veces el mismo outpoint en la misma transacción
    let tx_double_in = Transaction::new(
        1,
        vec![
            TxInput::new(outpoint, vec![], kp.public_key().as_bytes().to_vec()),
            TxInput::new(outpoint, vec![], kp.public_key().as_bytes().to_vec()),
        ],
        vec![TxOutput::new(Amount::from_tokens(5).unwrap(), addr)],
        BlockHeight::new(0),
    )
    .unwrap();

    let res = utxo_set.validate_transaction(&tx_double_in, BlockHeight::new(1));
    assert_eq!(res, Err(UtxoError::DoubleSpendAttempt(outpoint)));
}

#[test]
fn test_insufficient_funds_rejection() {
    let mut utxo_set = UtxoSet::new();
    let kp = MlDsa87KeyPair::generate().unwrap();
    let addr = hash512(kp.public_key().as_bytes());

    let outpoint = OutPoint::new(hash512(b"tx_base2"), 0);
    utxo_set.insert(
        outpoint,
        UtxoEntry::new_regular(TxOutput::new(Amount::from_tokens(10).unwrap(), addr), BlockHeight::new(0)),
    );

    // Intento de enviar 20 tokens cuando solo se tienen 10
    let mut tx_overspend = Transaction::new(
        1,
        vec![TxInput::new(outpoint, vec![], kp.public_key().as_bytes().to_vec())],
        vec![TxOutput::new(Amount::from_tokens(20).unwrap(), addr)],
        BlockHeight::new(0),
    )
    .unwrap();

    let sighash = tx_overspend.sighash(0).unwrap();
    let sig = kp.sign(sighash.as_bytes()).unwrap();
    tx_overspend.inputs[0].signature = sig.as_bytes().to_vec();

    let res = utxo_set.validate_transaction(&tx_overspend, BlockHeight::new(1));
    assert!(matches!(res, Err(UtxoError::InsufficientFunds { .. })));
}

#[test]
fn test_coinbase_maturity_enforcement() {
    let mut utxo_set = UtxoSet::new();
    let kp = MlDsa87KeyPair::generate().unwrap();
    let addr = hash512(kp.public_key().as_bytes());

    let outpoint = OutPoint::new(hash512(b"coinbase_tx"), 0);
    // Creado en bloque 50. Madurez requerida: 50 + 100 = bloque 150.
    utxo_set.insert(
        outpoint,
        UtxoEntry::new_coinbase(TxOutput::new(Amount::from_tokens(50).unwrap(), addr), BlockHeight::new(50)),
    );

    let mut tx = Transaction::new(
        1,
        vec![TxInput::new(outpoint, vec![], kp.public_key().as_bytes().to_vec())],
        vec![TxOutput::new(Amount::from_tokens(49).unwrap(), addr)],
        BlockHeight::new(0),
    )
    .unwrap();
    let sighash = tx.sighash(0).unwrap();
    let sig = kp.sign(sighash.as_bytes()).unwrap();
    tx.inputs[0].signature = sig.as_bytes().to_vec();

    // A la altura 100 (< 150), debe ser rechazado
    let res_immature = utxo_set.validate_transaction(&tx, BlockHeight::new(100));
    assert!(matches!(res_immature, Err(UtxoError::CoinbaseImmature { .. })));

    // A la altura 150, debe ser aceptado
    let res_mature = utxo_set.validate_transaction(&tx, BlockHeight::new(150));
    assert!(res_mature.is_ok());
}

#[test]
fn test_block_applicator_atomic_rollback() {
    let mut utxo_set = UtxoSet::new();
    let total_blocks = BlockHeight::new(1_000_000);
    let height = BlockHeight::new(1);

    let miner_kp = MlDsa87KeyPair::generate().unwrap();
    let miner_addr = hash512(miner_kp.public_key().as_bytes());

    // Calculamos el subsidio legítimo para el bloque 1
    let reward = rots_monetary::BlockRewardCalculator::block_reward(height, total_blocks).unwrap();
    let coinbase = CoinbaseBuilder::build(height, reward, miner_addr, b"bloque_1").unwrap();

    let initial_len = utxo_set.len();

    // Creamos una transacción regular con outpoint inexistente (fallará)
    let bad_tx = Transaction::new(
        1,
        vec![TxInput::new(OutPoint::new(hash512(b"inexistente"), 0), vec![], vec![])],
        vec![TxOutput::new(Amount::from_tokens(1).unwrap(), miner_addr)],
        BlockHeight::new(0),
    )
    .unwrap();

    let res = BlockApplicator::apply_block(
        &mut utxo_set,
        &coinbase,
        &[bad_tx],
        height,
        total_blocks,
    );

    assert!(res.is_err(), "El bloque con transacción inválida debe ser rechazado");
    assert_eq!(
        utxo_set.len(),
        initial_len,
        "El estado UTXO debe revertirse atómicamente al 100%"
    );
}

#[test]
fn test_confidential_utxo_validation_and_tamper_rejection() {
    use curve25519_dalek::scalar::Scalar;
    use rand_core::OsRng;
    use rots_crypto_zk::{ExcessSignature, PedersenCommitment, RangeProof};

    let mut rng = OsRng;
    let mut utxo_set = UtxoSet::new();

    let alice_kp = MlDsa87KeyPair::generate().unwrap();
    let alice_addr = hash512(alice_kp.public_key().as_bytes());
    let bob_kp = MlDsa87KeyPair::generate().unwrap();
    let bob_addr = hash512(bob_kp.public_key().as_bytes());

    // UTXO inicial de Alice: 100 Kellys explícitos
    let genesis_txid = hash512(b"alice_genesis");
    let alice_outpoint = OutPoint::new(genesis_txid, 0);
    let alice_amount = Amount::from_kelly(100).unwrap();

    utxo_set.insert(
        alice_outpoint,
        UtxoEntry::new_regular(TxOutput::new(alice_amount, alice_addr), BlockHeight::new(0)),
    );

    // Salidas confidenciales: 60 Kellys para Bob, 39 Kellys de vuelto para Alice (1 Kelly fee)
    let val_bob = Amount::from_kelly(60).unwrap().as_allianz() as u64;
    let val_change = Amount::from_kelly(39).unwrap().as_allianz() as u64;

    let r_bob = Scalar::random(&mut rng);
    let r_change = Scalar::random(&mut rng);

    let comm_bob = PedersenCommitment::commit(val_bob, &r_bob);
    let comm_change = PedersenCommitment::commit(val_change, &r_change);

    let proof_bob = RangeProof::prove(val_bob, &r_bob, 64, &mut rng).unwrap();
    let proof_change = RangeProof::prove(val_change, &r_change, 64, &mut rng).unwrap();

    let out_bob = TxOutput::new_confidential(bob_addr, comm_bob, proof_bob);
    let out_change = TxOutput::new_confidential(alice_addr, comm_change, proof_change);
    let out_fee = TxOutput::new(Amount::from_kelly(1).unwrap(), Hash512::ZERO);

    // Delta blinding = r_in - r_out = 0 - (r_bob + r_change)
    let delta_blinding = -(r_bob + r_change);

    // Transacción provisional para calcular sighash
    let mut tx = Transaction::new(
        1,
        vec![TxInput::new(alice_outpoint, vec![], alice_kp.public_key().as_bytes().to_vec())],
        vec![out_bob, out_change, out_fee],
        BlockHeight::new(0),
    ).unwrap();

    let sighash = tx.sighash(0).unwrap();
    let excess_sig = ExcessSignature::sign(&delta_blinding, sighash.as_bytes(), &mut rng);
    tx.excess_signature = Some(excess_sig);

    // Firma de autorización de entrada por Alice
    let sig_pqc = alice_kp.sign(sighash.as_bytes()).unwrap();
    tx.inputs[0].signature = sig_pqc.as_bytes().to_vec();

    // 1. Validación honesta de la transacción confidencial
    let fee = utxo_set
        .validate_transaction(&tx, BlockHeight::new(1))
        .expect("Validación confidencial honesta exitosa");
    assert_eq!(fee, Amount::from_kelly(1).unwrap());

    // 2. Intento de inflación o firma de exceso inválida
    let bad_delta = delta_blinding + Scalar::ONE;
    let bad_excess_sig = ExcessSignature::sign(&bad_delta, sighash.as_bytes(), &mut rng);
    let mut bad_tx = tx.clone();
    bad_tx.excess_signature = Some(bad_excess_sig);

    let err_balance = utxo_set.validate_transaction(&bad_tx, BlockHeight::new(1));
    assert!(matches!(err_balance, Err(UtxoError::ConfidentialVerificationFailed(_))));

    // 3. Intento de minteo encubierto omitiendo la firma de exceso (ataque ROTS-CRIT-01)
    let mut missing_excess_tx = tx.clone();
    missing_excess_tx.excess_signature = None;
    let err_missing = utxo_set.validate_transaction(&missing_excess_tx, BlockHeight::new(1));
    assert!(
        matches!(err_missing, Err(UtxoError::ConfidentialVerificationFailed(_))),
        "La omisión de excess_signature en transacción confidencial DEBE ser rechazada"
    );
}

#[test]
fn test_block_applicator_coinbase_locktime_and_fee_accounting() {
    let mut utxo_set = UtxoSet::new();

    let miner_id = hash512(b"miner_1");
    let alice_kp = MlDsa87KeyPair::generate().unwrap();
    let alice_addr = hash512(alice_kp.public_key().as_bytes());
    let bob_addr = hash512(b"bob_address");

    // Fondeo inicial
    let fund_outpoint = OutPoint::new(hash512(b"fund_tx"), 0);
    let fund_amount = Amount::from_tokens(100).unwrap();
    utxo_set.insert(
        fund_outpoint,
        UtxoEntry::new_regular(TxOutput::new(fund_amount, alice_addr), BlockHeight::new(0)),
    );

    // Alice envía 70 tokens a Bob, 25 tokens de cambio, pagando 5 tokens de comisión
    let send_amount = Amount::from_tokens(70).unwrap();
    let change_amount = Amount::from_tokens(25).unwrap();
    let expected_fee = Amount::from_tokens(5).unwrap();

    let mut tx = Transaction::new(
        1,
        vec![TxInput::new(fund_outpoint, vec![], alice_kp.public_key().as_bytes().to_vec())],
        vec![
            TxOutput::new(send_amount, bob_addr),
            TxOutput::new(change_amount, alice_addr),
        ],
        BlockHeight::new(0),
    ).unwrap();

    let sighash = tx.sighash(0).unwrap();
    let sig = alice_kp.sign(sighash.as_bytes()).unwrap();
    tx.inputs[0].signature = sig.as_bytes().to_vec();

    let height = BlockHeight::new(1);
    let total_blocks = BlockHeight::new(1_000_000);

    // Calcular comisiones usando el método de BlockApplicator
    let computed_fees = BlockApplicator::compute_block_fees(&utxo_set, &[tx.clone()], height)
        .expect("Cálculo de comisiones debe ser exitoso");
    assert_eq!(computed_fees, expected_fee);

    let subsidy = rots_monetary::BlockRewardCalculator::block_reward(height, total_blocks).unwrap();
    let total_allowed_reward = subsidy.checked_add(computed_fees).unwrap();

    // 1. Caso Error: Coinbase con lock_time incorrecto (ataque de reutilización entre alturas)
    let bad_locktime_coinbase = CoinbaseBuilder::build(
        BlockHeight::new(999), // Altura incorrecta
        total_allowed_reward,
        miner_id,
        b"bad_locktime",
    ).unwrap();

    let err_locktime = BlockApplicator::apply_block(
        &mut utxo_set.clone(),
        &bad_locktime_coinbase,
        &[tx.clone()],
        height,
        total_blocks,
    );
    assert!(
        matches!(err_locktime, Err(UtxoError::InvalidBlockCoinbaseRule)),
        "Coinbase con altura disconforme debe ser rechazada"
    );

    // 2. Caso Error: Minero intenta inflar o cobrar comisiones de más (subsidy + 6 tokens)
    let greedy_reward = total_allowed_reward.checked_add(Amount::from_tokens(1).unwrap()).unwrap();
    let greedy_coinbase = CoinbaseBuilder::build(
        height,
        greedy_reward,
        miner_id,
        b"greedy_miner",
    ).unwrap();

    let err_greedy = BlockApplicator::apply_block(
        &mut utxo_set.clone(),
        &greedy_coinbase,
        &[tx.clone()],
        height,
        total_blocks,
    );
    assert!(
        matches!(err_greedy, Err(UtxoError::InvalidCoinbaseSubsidy { claimed, allowed }) if claimed > allowed),
        "Minero que cobra más recompensa de la autorizada debe ser rechazado"
    );

    // 3. Caso Éxito: Minero cobra exactamente subsidio + comisiones
    let honest_coinbase = CoinbaseBuilder::build(
        height,
        total_allowed_reward,
        miner_id,
        b"honest_miner",
    ).unwrap();

    let mut applied_set = utxo_set.clone();
    BlockApplicator::apply_block(
        &mut applied_set,
        &honest_coinbase,
        &[tx.clone()],
        height,
        total_blocks,
    ).expect("Bloque honesto con subsidio y comisiones debe aplicarse exitosamente");

    // El UTXO anterior de Alice fue consumido
    assert!(!applied_set.contains(&fund_outpoint));
    // El coinbase UTXO existe para el minero
    let miner_outpoint = OutPoint::new(honest_coinbase.tx_id(), 0);
    let miner_utxo = applied_set.get(&miner_outpoint).expect("Coinbase UTXO debe existir");
    assert_eq!(miner_utxo.output.amount, total_allowed_reward);
    assert!(miner_utxo.is_coinbase);
}

#[test]
fn test_block_applicator_with_recycled_subsidy() {
    let mut utxo_set = UtxoSet::new();
    let height = BlockHeight::new(10);
    let total_blocks = BlockHeight::new(1000);
    let miner_id = hash512(b"miner_recycling");

    let base_subsidy = BlockRewardCalculator::block_reward(height, total_blocks).unwrap();
    let recycled = Amount::from_tokens(25).unwrap();
    let total_allowed = base_subsidy.checked_add(recycled).unwrap();

    let recycled_coinbase = CoinbaseBuilder::build(
        height,
        total_allowed,
        miner_id,
        b"recycled_coinbase",
    ).unwrap();

    let res = BlockApplicator::apply_block_with_recycling(
        &mut utxo_set,
        &recycled_coinbase,
        &[],
        height,
        total_blocks,
        recycled,
    );
    assert!(res.is_ok(), "El bloque con subsidio reciclado debe aplicarse correctamente");

    let outpoint = OutPoint::new(recycled_coinbase.tx_id(), 0);
    assert!(utxo_set.contains(&outpoint));
}
