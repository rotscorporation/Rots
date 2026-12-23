use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_pqc::{
    Falcon1024KeyPair, HybridKeyPair, MlDsa87KeyPair,
};
use rots_crypto_zk::{PedersenCommitment, RangeProof};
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
    use rots_crypto_zk::Scalar;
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

    let proof_bob = RangeProof::prove_u128(val_bob as u128, &r_bob, &mut rng).unwrap();
    let proof_change = RangeProof::prove_u128(val_change as u128, &r_change, &mut rng).unwrap();

    let out_bob = TxOutput::new_confidential(bob_addr, comm_bob, proof_bob);
    let out_change = TxOutput::new_confidential(alice_addr, comm_change, proof_change);
    let out_fee = TxOutput::new(Amount::from_kelly(1).unwrap(), Hash512::ZERO);

    // Delta blinding = r_in - r_out = 0 - (r_bob + r_change)
    let _ = -(r_bob + r_change);

    // Transacción provisional para calcular sighash
    let mut tx = Transaction::new(
        1,
        vec![TxInput::new(alice_outpoint, vec![], alice_kp.public_key().as_bytes().to_vec())],
        vec![out_bob, out_change, out_fee],
        BlockHeight::new(0),
    ).unwrap();

    let sighash = tx.sighash(0).unwrap();
    let fee_val = Amount::from_kelly(1).unwrap().as_allianz();
    let in_comm_alice = PedersenCommitment::commit_public(alice_amount.as_allianz());
    let excess_sig = ExcessSignature::sign_balance(
        &[in_comm_alice],
        &[comm_bob, comm_change],
        fee_val,
        &[alice_amount.as_allianz()],
        &[Scalar::ZERO],
        &[val_bob as u128, val_change as u128],
        &[r_bob, r_change],
        sighash.as_bytes(),
    )
    .unwrap();
    tx.excess_signature = Some(excess_sig);

    // Firma de autorización de entrada por Alice
    let sig_pqc = alice_kp.sign(sighash.as_bytes()).unwrap();
    tx.inputs[0].signature = sig_pqc.as_bytes().to_vec();

    // 1. Validación honesta de la transacción confidencial
    let fee = utxo_set
        .validate_transaction(&tx, BlockHeight::new(1))
        .expect("Validación confidencial honesta exitosa");
    assert_eq!(fee, Amount::from_kelly(1).unwrap());

    // 2. Intento de inflación o prueba STARK sobre un compromiso falso (no coincide con in_comm_alice)
    let forged_in_comm = PedersenCommitment::commit_public(alice_amount.as_allianz() + 1);
    let bad_excess_sig = ExcessSignature::sign_balance(
        &[forged_in_comm],
        &[comm_bob, comm_change],
        fee_val + 1,
        &[alice_amount.as_allianz() + 1],
        &[Scalar::ZERO],
        &[val_bob as u128, val_change as u128],
        &[r_bob, r_change],
        sighash.as_bytes(),
    )
    .unwrap();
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

    // 4. Aplicar la transacción honesta para que el UTXO confidencial de Bob pase a estar activo en el ledger
    let applied_fee = utxo_set.apply_transaction(&tx, BlockHeight::new(1)).unwrap();
    assert_eq!(applied_fee, Amount::from_kelly(1).unwrap());
    let bob_outpoint = OutPoint::new(tx.tx_id(), 0);
    assert!(utxo_set.contains(&bob_outpoint));
    assert_eq!(utxo_set.get(&bob_outpoint).unwrap().output.amount, Amount::ZERO);
    assert!(utxo_set.get(&bob_outpoint).unwrap().output.is_confidential());

    // 5. [AUD-01 Verificación] Bob gasta su UTXO confidencial (60 Kellys) pagando 1 Kelly de comisión explícita
    //    y enviando 40 Kellys a Charlie (confidencial) + 19 Kellys de cambio a sí mismo (confidencial).
    let charlie_kp = MlDsa87KeyPair::generate().unwrap();
    let charlie_addr = hash512(charlie_kp.public_key().as_bytes());

    let val_charlie = Amount::from_kelly(40).unwrap().as_allianz() as u64;
    let val_bob_change = Amount::from_kelly(19).unwrap().as_allianz() as u64;

    let r_charlie = Scalar::random(&mut rng);
    let r_bob_change = Scalar::random(&mut rng);

    let comm_charlie = PedersenCommitment::commit(val_charlie, &r_charlie);
    let comm_bob_change = PedersenCommitment::commit(val_bob_change, &r_bob_change);

    let proof_charlie = RangeProof::prove_u128(val_charlie as u128, &r_charlie, &mut rng).unwrap();
    let proof_bob_change = RangeProof::prove_u128(val_bob_change as u128, &r_bob_change, &mut rng).unwrap();

    let out_charlie = TxOutput::new_confidential(charlie_addr, comm_charlie, proof_charlie);
    let out_bob_change = TxOutput::new_confidential(bob_addr, comm_bob_change, proof_bob_change);
    let out_fee2 = TxOutput::new(Amount::from_kelly(1).unwrap(), Hash512::ZERO);

    // Delta blinding de Bob: r_bob (entrada) - (r_charlie + r_bob_change)
    let _ = r_bob - (r_charlie + r_bob_change);

    let mut tx_bob = Transaction::new(
        1,
        vec![TxInput::new(bob_outpoint, vec![], bob_kp.public_key().as_bytes().to_vec())],
        vec![out_charlie, out_bob_change, out_fee2],
        BlockHeight::new(0),
    ).unwrap();

    let sighash_bob = tx_bob.sighash(0).unwrap();
    let excess_sig_bob = ExcessSignature::sign_balance(
        &[comm_bob],
        &[comm_charlie, comm_bob_change],
        Amount::from_kelly(1).unwrap().as_allianz(),
        &[val_bob as u128],
        &[r_bob],
        &[val_charlie as u128, val_bob_change as u128],
        &[r_charlie, r_bob_change],
        sighash_bob.as_bytes(),
    )
    .unwrap();
    tx_bob.excess_signature = Some(excess_sig_bob);

    let sig_pqc_bob = bob_kp.sign(sighash_bob.as_bytes()).unwrap();
    tx_bob.inputs[0].signature = sig_pqc_bob.as_bytes().to_vec();

    // Bob gasta exitosamente su UTXO confidencial pagando comisión explícita sin error de fondos insuficientes
    let fee_bob = utxo_set
        .validate_transaction(&tx_bob, BlockHeight::new(2))
        .expect("El gasto de UTXO confidencial con comisión debe ser admitido legítimamente");
    assert_eq!(fee_bob, Amount::from_kelly(1).unwrap());

    let fee_bob_applied = utxo_set.apply_transaction(&tx_bob, BlockHeight::new(2)).unwrap();
    assert_eq!(fee_bob_applied, Amount::from_kelly(1).unwrap());
    assert!(!utxo_set.contains(&bob_outpoint), "El UTXO confidencial de Bob debe haber sido consumido");
    let charlie_outpoint = OutPoint::new(tx_bob.tx_id(), 0);
    assert!(utxo_set.contains(&charlie_outpoint), "El nuevo UTXO confidencial de Charlie debe existir");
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

#[test]
fn test_vuln_utxo_01_confidential_coinbase_rejected_and_rolled_back() {
    use rots_crypto_zk::Scalar;
    use rand_core::OsRng;
    let mut rng = OsRng;
    let mut utxo_set = UtxoSet::new();
    let height = BlockHeight::new(10);
    let total_blocks = BlockHeight::new(1_000_000);

    // Initial UTXO in set to verify rollback
    let initial_op = OutPoint::new(hash512(b"init_tx"), 0);
    let initial_entry = rots_utxo::UtxoEntry::new_regular(
        TxOutput::new(Amount::from_tokens(100).unwrap(), hash512(b"alice")),
        BlockHeight::new(1),
    );
    utxo_set.insert(initial_op, initial_entry.clone());

    // Create a regular transaction spending initial_op
    let tx_in = TxInput::new(initial_op, vec![1, 2, 3], vec![4, 5, 6]);
    let tx_out = TxOutput::new(Amount::from_tokens(90).unwrap(), hash512(b"bob"));
    let reg_tx = Transaction::new(1, vec![tx_in], vec![tx_out], BlockHeight::new(0)).unwrap();

    // Create a coinbase transaction with a confidential output
    let r = Scalar::random(&mut rng);
    let comm = PedersenCommitment::commit(50u64, &r);
    let proof = RangeProof::prove_u128(50u128, &r, &mut rng).unwrap();
    let conf_out = TxOutput::new_confidential(hash512(b"miner_zk"), comm, proof);
    let coinbase_input = TxInput::new_coinbase(b"malicious_confidential_coinbase");
    assert!(
        Transaction::new_coinbase(1, coinbase_input.clone(), vec![conf_out.clone()], height).is_err(),
        "new_coinbase debe rechazar salidas confidenciales"
    );
    let bad_coinbase = Transaction {
        version: 1,
        inputs: vec![coinbase_input],
        outputs: vec![conf_out],
        lock_time: height,
        excess_signature: None,
    };

    let res = BlockApplicator::apply_block(
        &mut utxo_set,
        &bad_coinbase,
        &[reg_tx],
        height,
        total_blocks,
    );

    assert_eq!(
        res,
        Err(UtxoError::ConfidentialVerificationFailed(
            "Coinbase no puede ser confidencial".into()
        )),
        "Coinbase confidencial debe ser rechazado inmediatamente"
    );

    // Ensure rollback was performed: initial_op is still in utxo_set and unspent
    assert_eq!(utxo_set.get(&initial_op), Some(&initial_entry));
}

#[test]
fn test_vuln_utxo_07_commitment_tree_and_leaf_commitments_strict_sync() {
    use rand_core::OsRng;
    use rots_crypto_zk::{ExcessSignature, Scalar};

    let mut utxo_set = UtxoSet::new();
    let mut rng = OsRng;

    let alice_kp = MlDsa87KeyPair::generate().unwrap();
    let alice_addr = hash512(alice_kp.public_key().as_bytes());

    // C-04: Una salida híbrida ambigua con pqc_commitment en solitario (sin kem/payload) DEBE ser rechazada
    let pqc_comm = hash512(b"pqc_leaf_1");
    let ambiguous_out = TxOutput {
        amount: Amount::from_allianz(10_000),
        recipient_pubkey_hash: hash512(b"dest"),
        commitment: None,
        range_proof: None,
        kem_ciphertext: None,
        pqc_commitment: Some(pqc_comm),
        encrypted_payload: None,
    };
    assert!(!ambiguous_out.is_valid_amount());

    let prev_op = OutPoint::new(hash512(b"prev"), 0);
    utxo_set.insert(
        prev_op,
        rots_utxo::UtxoEntry::new_regular(
            TxOutput::new(Amount::from_allianz(20_000), alice_addr),
            BlockHeight::new(1),
        ),
    );

    // Salida PQC dual-binding completa y válida
    let r_out = Scalar::random(&mut rng);
    let out_comm = PedersenCommitment::commit(10_000u128, &r_out);
    let out_proof = RangeProof::prove_u128(10_000u128, &r_out, &mut rng).unwrap();
    let dest_owner = hash512(b"dest_pqc_owner");
    let out = TxOutput::new_pqc_dual_binding(
        vec![7u8; 1568],
        pqc_comm,
        vec![9u8; 80],
        dest_owner,
        out_comm,
        out_proof,
    );
    let fee_out = TxOutput::new(Amount::from_allianz(10_000), Hash512::ZERO);

    let tx_in = TxInput::new(
        prev_op,
        Vec::new(),
        alice_kp.public_key().as_bytes().to_vec(),
    );
    let mut tx = Transaction::new(1, vec![tx_in], vec![out, fee_out], BlockHeight::new(0)).unwrap();

    let sighash = tx.sighash(0).unwrap();
    let in_comm = PedersenCommitment::commit_public(20_000u128);
    let excess_sig = ExcessSignature::sign_balance(
        &[in_comm],
        &[out_comm],
        10_000u128,
        &[20_000u128],
        &[Scalar::ZERO],
        &[10_000u128],
        &[r_out],
        sighash.as_bytes(),
    )
    .unwrap();
    tx.excess_signature = Some(excess_sig);
    let sig = alice_kp.sign(sighash.as_bytes()).unwrap();
    tx.inputs[0].signature = sig.as_bytes().to_vec();

    let tree_len_before = utxo_set.commitment_tree().len();
    assert_eq!(tree_len_before, 0);

    // Tras aplicar, commitment_tree, leaf_commitments y leaf_owners quedan en sincronía 1:1 estricta
    let fee = utxo_set.apply_transaction(&tx, BlockHeight::new(2)).unwrap();
    assert_eq!(fee, Amount::from_allianz(10_000));

    assert_eq!(utxo_set.commitment_tree().len(), 1);
    assert_eq!(utxo_set.get_pedersen_commitment_for_leaf(0), Some(out_comm));
    assert_eq!(utxo_set.get_leaf_owner(0), Some(dest_owner));
    assert_eq!(utxo_set.len(), 0, "Salida PQC confidencial no debe duplicarse en entries");
}

#[test]
fn test_transparent_explicit_fee_output_to_zero_preserves_supply_and_account_atomic_overflow() {
    let mut utxo_set = UtxoSet::new();
    let alice_kp = MlDsa87KeyPair::generate().unwrap();
    let alice_addr = hash512(alice_kp.public_key().as_bytes());
    let bob_addr = hash512(b"bob_dest");

    let op = OutPoint::new(hash512(b"fee_zero_src"), 0);
    utxo_set.insert(
        op,
        rots_utxo::UtxoEntry::new_regular(
            TxOutput::new(Amount::from_allianz(10_000), alice_addr),
            BlockHeight::new(1),
        ),
    );

    // Transacción transparente con 7000 a Bob y 2000 explícitos a Hash512::ZERO (comisión) + 1000 implícitos = 3000 comisión total
    let mut tx = Transaction::new(
        1,
        vec![TxInput::new(op, vec![], alice_kp.public_key().as_bytes().to_vec())],
        vec![
            TxOutput::new(Amount::from_allianz(7_000), bob_addr),
            TxOutput::new(Amount::from_allianz(2_000), Hash512::ZERO),
        ],
        BlockHeight::new(0),
    )
    .unwrap();
    let sighash = tx.sighash(0).unwrap();
    tx.inputs[0].signature = alice_kp.sign(sighash.as_bytes()).unwrap().as_bytes().to_vec();

    let fee = utxo_set.apply_transaction(&tx, BlockHeight::new(2)).unwrap();
    assert_eq!(fee, Amount::from_allianz(3_000));
    assert_eq!(utxo_set.get_balance(&bob_addr), Amount::from_allianz(7_000));
    assert_eq!(utxo_set.get_balance(&Hash512::ZERO), Amount::ZERO);

    // Verificar atomicidad de AccountLedgerState::credit ante desbordamiento u128
    let mut accounts = rots_utxo::AccountLedgerState::new();
    let huge = Amount::from_allianz(u128::MAX - 10);
    accounts.credit(&bob_addr, huge, BlockHeight::new(2)).unwrap();
    let err = accounts.credit(&bob_addr, Amount::from_allianz(100), BlockHeight::new(3));
    assert!(err.is_err());
    let entry = accounts.get_account(&bob_addr).unwrap();
    assert_eq!(entry.balance, huge, "Saldo no debe alterarse tras fallo por overflow");
    assert_eq!(entry.last_updated_height, BlockHeight::new(2));
}

#[test]
fn test_aud_m03_compact_batch_tx_without_change_validates_exact_fee() {
    use rots_tx::{CompactBatchTx, CompactInputRef, CompactRecipient};

    let mut utxo_set = UtxoSet::new();
    let mut sender_pk = vec![0xAAu8; 49];
    sender_pk[48] = 10; // altura XMSS válida (XMSS_DEFAULT_HEIGHT)
    let sender_addr = hash512(&sender_pk);
    let recipient_addr = hash512(b"compact_recipient");

    let op = OutPoint::new(hash512(b"compact_src"), 0);
    utxo_set.insert(
        op,
        UtxoEntry::new_regular(
            TxOutput::new(Amount::from_allianz(10_000), sender_addr),
            BlockHeight::new(1),
        ),
    );

    let sender_id = utxo_set.account_index_mut().register_xmss_pubkey(&sender_pk).unwrap();
    let input_ref = CompactInputRef::new(1, 0, 0);
    utxo_set.account_index_mut().register_utxo(input_ref, op);

    // Caso inválido: has_change = false pero amount (8_000) + fee (500) != input (10_000)
    let bad_compact = CompactBatchTx {
        input_ref,
        sender_account_id: sender_id.0,
        recipient: CompactRecipient::FullAddress(recipient_addr),
        amount: 8_000,
        fee: 500,
        has_change: false,
        leaf_index: 0,
        msg_nonce: 1,
        lock_time: 0,
    };
    let err = BlockApplicator::resolve_compact_batch_tx(&bad_compact, &utxo_set);
    assert_eq!(
        err,
        Err(UtxoError::InvalidFeeCalculation),
        "AUD-M03: has_change=false debe exigir amount + fee == input_amount"
    );

    // Caso válido: amount (8_000) + fee (2_000) == input (10_000)
    let good_compact = CompactBatchTx {
        fee: 2_000,
        ..bad_compact
    };
    let resolved = BlockApplicator::resolve_compact_batch_tx(&good_compact, &utxo_set)
        .expect("CompactBatchTx canónica sin cambio debe resolverse correctamente");
    assert_eq!(resolved.outputs.len(), 1);
    assert_eq!(resolved.outputs[0].amount, Amount::from_allianz(8_000));
}

#[test]
fn test_aud9_b04_monolithic_coinbase_skips_zero_outputs() {
    let mut utxo_set = UtxoSet::new();
    let cb_zero_amount = Transaction::new_coinbase(
        1,
        TxInput::new_coinbase(b"zero_cb"),
        vec![TxOutput::new(Amount::ZERO, hash512(b"miner"))],
        BlockHeight::new(1),
    )
    .unwrap();
    utxo_set.apply_coinbase(&cb_zero_amount, BlockHeight::new(1));
    assert_eq!(
        utxo_set.len(),
        0,
        "AUD9-B04: Salida coinbase con monto 0 no debe insertarse en UtxoSet"
    );

    let cb_zero_addr = Transaction::new_coinbase(
        1,
        TxInput::new_coinbase(b"zero_addr_cb"),
        vec![TxOutput::new(Amount::from_allianz(500), Hash512::ZERO)],
        BlockHeight::new(2),
    )
    .unwrap();
    utxo_set.apply_coinbase(&cb_zero_addr, BlockHeight::new(2));
    assert_eq!(
        utxo_set.len(),
        0,
        "AUD9-B04: Salida coinbase hacia dirección nula no debe insertarse en UtxoSet"
    );
}
