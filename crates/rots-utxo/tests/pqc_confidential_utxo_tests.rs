//! Pruebas de integración para transacciones confidenciales post-cuánticas (PQC Stealth)
//! en UtxoSet y BlockApplicator (Remediación de UTX-01 y UTX-02).

use rots_crypto_zk::Scalar;
use rand_core::OsRng;
use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_pqc::mldsa::MlDsa87KeyPair;
use rots_crypto_zk::{ExcessSignature, PedersenCommitment, PqcNullifier, RangeProof};
use rots_tx::{Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{BlockApplicator, UtxoError, UtxoSet};

#[test]
fn test_pqc_confidential_transaction_validation_and_application() {
    let mut rng = OsRng;
    let mut utxo_set = UtxoSet::new();

    // 1. Configuramos un UTXO confidencial post-cuántico previo en el acumulador y registro homomórfico
    let keypair = MlDsa87KeyPair::generate().unwrap();
    let pk_bytes = keypair.public_key().as_bytes().to_vec();
    let in_val = 50_000u64;
    let r_in = Scalar::random(&mut rng);
    let in_comm = PedersenCommitment::commit(in_val, &r_in);
    utxo_set.append_leaf_commitment_with_owner(in_comm, hash512(&pk_bytes));

    let initial_comm = hash512(b"initial_stealth_commitment");
    utxo_set.commitment_tree_mut().append(initial_comm).unwrap();
    let anchor_root = utxo_set.commitment_tree().root();
    let branch = utxo_set.commitment_tree().prove_membership(0).unwrap();

    let nullifier = PqcNullifier::from_bytes([42u8; 64]);

    // 2. Construir entrada confidencial PQC
    let input = TxInput::new_pqc_confidential(
        anchor_root,
        nullifier,
        branch,
        Vec::new(),
        pk_bytes.clone(),
    );

    // Salida PQC confidencial nueva con doble vinculación (Pedersen + RangeProof + PQC Stealth)
    let out_val = 45_000u64;
    let r_out = Scalar::random(&mut rng);
    let out_comm = PedersenCommitment::commit(out_val, &r_out);
    let out_proof = RangeProof::prove_u128(out_val as u128, &r_out, &mut rng).unwrap();

    let new_comm = hash512(b"new_stealth_commitment");
    let out_pqc = TxOutput::new_pqc_dual_binding(
        vec![1u8; 1568], // Simulación de texto cifrado ML-KEM
        new_comm,
        vec![2u8; 80],   // Carga cifrada
        hash512(b"recipient_stealth_key"),
        out_comm,
        out_proof,
    );

    // Salida explícita de fee hacia la red/minero (5,000 Allianz)
    let fee_out = TxOutput::new(Amount::from_allianz(5_000), Hash512::ZERO);

    let mut tx = Transaction::new(
        1,
        vec![input],
        vec![out_pqc, fee_out],
        BlockHeight::new(0),
    )
    .unwrap();

    // 3. Prueba STARK de balance para certificar conservación estricta
    let _ = r_in - r_out;
    let sighash = tx.sighash(0).unwrap();
    let excess_sig = ExcessSignature::sign_balance(
        &[in_comm],
        &[out_comm],
        5_000,
        &[50_000],
        &[r_in],
        &[45_000],
        &[r_out],
        sighash.as_bytes(),
    )
    .unwrap();
    tx.excess_signature = Some(excess_sig);

    // Firmar la entrada con ML-DSA-87 sobre el sighash
    let sig = keypair.sign(sighash.as_bytes()).unwrap();
    tx.inputs[0].signature = sig.as_bytes().to_vec();

    // 4. Validar la transacción en el conjunto UTXO
    assert!(tx.is_pqc_confidential());
    let fee = utxo_set
        .validate_transaction(&tx, BlockHeight::new(1))
        .expect("La transacción PQC confidencial con doble vinculación debe ser válida");
    assert_eq!(fee, Amount::from_allianz(5_000));

    // 5. Aplicar la transacción al UtxoSet
    let applied_fee = utxo_set
        .apply_transaction(&tx, BlockHeight::new(1))
        .expect("Debe aplicarse exitosamente al UtxoSet");
    assert_eq!(applied_fee, Amount::from_allianz(5_000));

    // 6. Verificar mutaciones del estado post-cuántico
    assert!(utxo_set.nullifier_set().is_spent(&nullifier));
    assert_eq!(utxo_set.commitment_tree().len(), 2);
    assert_eq!(utxo_set.commitment_tree().leaves()[1], new_comm);
    assert_eq!(utxo_set.get_pedersen_commitment_for_leaf(1), Some(out_comm));

    // 7. Intentar gastar nuevamente con el mismo Nullifier debe ser rechazado
    let err = utxo_set
        .validate_transaction(&tx, BlockHeight::new(2))
        .unwrap_err();
    assert_eq!(err, UtxoError::NullifierAlreadySpent(nullifier));
}

#[test]
fn test_pqc_inflation_attempt_rejection() {
    let mut rng = OsRng;
    let mut utxo_set = UtxoSet::new();

    let keypair = MlDsa87KeyPair::generate().unwrap();
    let pk_bytes = keypair.public_key().as_bytes().to_vec();
    let in_val = 1_000u64;
    let r_in = Scalar::random(&mut rng);
    let in_comm = PedersenCommitment::commit(in_val, &r_in);
    utxo_set.append_leaf_commitment_with_owner(in_comm, hash512(&pk_bytes));

    let initial_comm = hash512(b"alice_initial_stealth");
    utxo_set.commitment_tree_mut().append(initial_comm).unwrap();
    let anchor_root = utxo_set.commitment_tree().root();
    let branch = utxo_set.commitment_tree().prove_membership(0).unwrap();

    let nullifier = PqcNullifier::from_bytes([55u8; 64]);

    let input = TxInput::new_pqc_confidential(
        anchor_root,
        nullifier,
        branch,
        Vec::new(),
        pk_bytes,
    );

    // Intento 1: Salida sin compromiso Pedersen (ataque de inflación ciega)
    let bad_out_no_comm = TxOutput::new_pqc_confidential(
        vec![1u8; 1568],
        hash512(b"inflated_leaf"),
        vec![2u8; 80],
        hash512(b"stealth_dest"),
    );
    let mut bad_tx_1 = Transaction::new(
        1,
        vec![input.clone()],
        vec![bad_out_no_comm],
        BlockHeight::new(0),
    )
    .unwrap();

    let sighash_1 = bad_tx_1.sighash(0).unwrap();
    bad_tx_1.inputs[0].signature = keypair.sign(sighash_1.as_bytes()).unwrap().as_bytes().to_vec();

    let res_1 = utxo_set.validate_transaction(&bad_tx_1, BlockHeight::new(1));
    assert!(
        matches!(res_1, Err(UtxoError::ConfidentialVerificationFailed(_))),
        "Salida PQC confidencial sin compromiso Pedersen DEBE ser rechazada"
    );

    // Intento 2: Salida que infla el valor a 1,000,000 allianz teniendo solo 1,000 de entrada
    let inflated_val = 1_000_000u64;
    let r_out = Scalar::random(&mut rng);
    let inflated_comm = PedersenCommitment::commit(inflated_val, &r_out);
    let proof = RangeProof::prove_u128(inflated_val as u128, &r_out, &mut rng).unwrap();

    let bad_out_inflated = TxOutput::new_pqc_dual_binding(
        vec![1u8; 1568],
        hash512(b"inflated_leaf_2"),
        vec![2u8; 80],
        hash512(b"stealth_dest_2"),
        inflated_comm,
        proof,
    );

    let mut bad_tx_2 = Transaction::new(
        1,
        vec![input],
        vec![bad_out_inflated],
        BlockHeight::new(0),
    )
    .unwrap();

    // El atacante intenta firmar un balance falso que no coincide con la entrada real
    let _ = r_in - r_out;
    let sighash = bad_tx_2.sighash(0).unwrap();
    let excess_sig = ExcessSignature::sign_balance(
        &[PedersenCommitment::commit(1_000_000u128, &r_in)],
        &[inflated_comm],
        0,
        &[1_000_000],
        &[r_in],
        &[1_000_000],
        &[r_out],
        sighash.as_bytes(),
    )
    .unwrap();
    bad_tx_2.excess_signature = Some(excess_sig);
    let sig_2 = keypair.sign(sighash.as_bytes()).unwrap();
    bad_tx_2.inputs[0].signature = sig_2.as_bytes().to_vec();

    let res_2 = utxo_set.validate_transaction(&bad_tx_2, BlockHeight::new(1));
    assert!(
        matches!(res_2, Err(UtxoError::ConfidentialVerificationFailed(_))),
        "Intento de inflación homomórfica PQC DEBE ser matemáticamente rechazado"
    );
}

#[test]
fn test_pqc_intra_tx_double_spend_rejection() {
    let mut utxo_set = UtxoSet::new();

    let initial_comm = hash512(b"stealth_comm_1");
    utxo_set.commitment_tree_mut().append(initial_comm).unwrap();
    let anchor_root = utxo_set.commitment_tree().root();
    let branch = utxo_set.commitment_tree().prove_membership(0).unwrap();

    let keypair = MlDsa87KeyPair::generate().unwrap();
    let pk_bytes = keypair.public_key().as_bytes().to_vec();
    let nullifier = PqcNullifier::from_bytes([99u8; 64]);

    // Dos entradas con el MISMO Nullifier dentro de la misma tx
    let in1 = TxInput::new_pqc_confidential(
        anchor_root,
        nullifier,
        branch.clone(),
        Vec::new(),
        pk_bytes.clone(),
    );
    let in2 = TxInput::new_pqc_confidential(
        anchor_root,
        nullifier,
        branch,
        Vec::new(),
        pk_bytes,
    );

    let out_pqc = TxOutput::new_pqc_confidential(
        vec![1u8; 1568],
        hash512(b"comm_2"),
        vec![2u8; 80],
        hash512(b"recipient"),
    );

    let tx = Transaction::new(
        1,
        vec![in1, in2],
        vec![out_pqc],
        BlockHeight::new(0),
    )
    .unwrap();

    let err = utxo_set
        .validate_transaction(&tx, BlockHeight::new(1))
        .unwrap_err();
    assert_eq!(err, UtxoError::NullifierAlreadySpent(nullifier));
}

#[test]
fn test_pqc_block_applicator_atomic_rollback() {
    let mut rng = OsRng;
    let mut utxo_set = UtxoSet::new();

    let keypair = MlDsa87KeyPair::generate().unwrap();
    let pk_bytes = keypair.public_key().as_bytes().to_vec();
    let in_val = 100_000u64;
    let r_in = Scalar::random(&mut rng);
    let in_comm = PedersenCommitment::commit(in_val, &r_in);
    utxo_set.append_leaf_commitment_with_owner(in_comm, hash512(&pk_bytes));

    let comm = hash512(b"accumulated_comm");
    utxo_set.commitment_tree_mut().append(comm).unwrap();
    let initial_state_root = utxo_set.state_root();
    let initial_tree_len = utxo_set.commitment_tree().len();

    let anchor_root = utxo_set.commitment_tree().root();
    let branch = utxo_set.commitment_tree().prove_membership(0).unwrap();

    let nullifier = PqcNullifier::from_bytes([77u8; 64]);

    let input = TxInput::new_pqc_confidential(
        anchor_root,
        nullifier,
        branch,
        Vec::new(),
        pk_bytes.clone(),
    );

    let out_val = 90_000u64;
    let r_out = Scalar::random(&mut rng);
    let out_comm = PedersenCommitment::commit(out_val, &r_out);
    let out_proof = RangeProof::prove_u128(out_val as u128, &r_out, &mut rng).unwrap();

    let new_comm = hash512(b"target_comm");
    let out_pqc = TxOutput::new_pqc_dual_binding(
        vec![1u8; 1568],
        new_comm,
        vec![2u8; 80],
        hash512(b"recip"),
        out_comm,
        out_proof,
    );

    let fee_out = TxOutput::new(Amount::from_allianz(10_000), Hash512::ZERO);

    let mut tx = Transaction::new(
        1,
        vec![input],
        vec![out_pqc, fee_out],
        BlockHeight::new(0),
    )
    .unwrap();

    let _ = r_in - r_out;
    let sighash = tx.sighash(0).unwrap();
    let excess_sig = ExcessSignature::sign_balance(
        &[in_comm],
        &[out_comm],
        10_000,
        &[100_000],
        &[r_in],
        &[90_000],
        &[r_out],
        sighash.as_bytes(),
    )
    .unwrap();
    tx.excess_signature = Some(excess_sig);

    let sig = keypair.sign(sighash.as_bytes()).unwrap();
    tx.inputs[0].signature = sig.as_bytes().to_vec();

    // Transacción coinbase con reclamo ILEGAL excesivo (subsidio inflacionario inválido)
    let coinbase_in = TxInput::new_coinbase(b"malicious_coinbase");
    let illegal_coinbase_out = TxOutput::new(Amount::from_allianz(1_000_000_000_000), hash512(b"miner"));
    let invalid_coinbase_tx = Transaction::new_coinbase(
        1,
        coinbase_in,
        vec![illegal_coinbase_out],
        BlockHeight::new(1),
    )
    .unwrap();

    // Intentamos aplicar el bloque: tx es válida pero el bloque falla por subsidio inválido
    let result = BlockApplicator::apply_block(
        &mut utxo_set,
        &invalid_coinbase_tx,
        &[tx],
        BlockHeight::new(1),
        BlockHeight::new(0),
    );

    assert!(result.is_err(), "El bloque debe ser rechazado por subsidio ilegal");

    // VERIFICACIÓN DEL ROLLBACK ATÓMICO:
    // 1. El Nullifier NO debe quedar marcado como gastado
    assert!(!utxo_set.nullifier_set().is_spent(&nullifier));
    // 2. El CommitmentTree debe revertirse a su longitud inicial
    assert_eq!(utxo_set.commitment_tree().len(), initial_tree_len);
    // 3. La raíz de estado debe ser idéntica a la inicial
    assert_eq!(utxo_set.state_root(), initial_state_root);
}

#[test]
fn test_utx_01_historical_nullifier_not_unmarked_on_failure() {
    let mut rng = OsRng;
    let mut utxo_set = UtxoSet::new();

    // Marcamos un nullifier histórico como gastado en el pasado
    let historical_nullifier = PqcNullifier::from_bytes([111u8; 64]);
    utxo_set.nullifier_set_mut().mark_spent(historical_nullifier).unwrap();
    assert!(utxo_set.nullifier_set().is_spent(&historical_nullifier));

    // Tx 1 honesta previa
    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let in_val = 50_000u64;
    let r_in = Scalar::random(&mut rng);
    let in_comm = PedersenCommitment::commit(in_val, &r_in);
    utxo_set.append_leaf_commitment_with_owner(in_comm, hash512(kp1.public_key().as_bytes()));
    let comm1 = hash512(b"comm_honest_1");
    utxo_set.commitment_tree_mut().append(comm1).unwrap();
    let anchor1 = utxo_set.commitment_tree().root();
    let branch1 = utxo_set.commitment_tree().prove_membership(0).unwrap();

    let nullifier1 = PqcNullifier::from_bytes([222u8; 64]);
    let input1 = TxInput::new_pqc_confidential(
        anchor1,
        nullifier1,
        branch1,
        Vec::new(),
        kp1.public_key().as_bytes().to_vec(),
    );

    let r_out1 = Scalar::random(&mut rng);
    let out_comm1 = PedersenCommitment::commit(45_000u64, &r_out1);
    let proof1 = RangeProof::prove_u128(45_000u128, &r_out1, &mut rng).unwrap();
    let out1 = TxOutput::new_pqc_dual_binding(
        vec![1u8; 1568],
        hash512(b"comm_honest_out"),
        vec![2u8; 80],
        hash512(b"recip1"),
        out_comm1,
        proof1,
    );
    let fee1 = TxOutput::new(Amount::from_allianz(5_000), Hash512::ZERO);

    let mut tx1 = Transaction::new(1, vec![input1], vec![out1, fee1.clone()], BlockHeight::new(0)).unwrap();
    let _ = r_in - r_out1;
    let sighash1 = tx1.sighash(0).unwrap();
    tx1.excess_signature = Some(
        ExcessSignature::sign_balance(
            &[in_comm],
            &[out_comm1],
            5_000,
            &[50_000],
            &[r_in],
            &[45_000],
            &[r_out1],
            sighash1.as_bytes(),
        )
        .unwrap(),
    );
    tx1.inputs[0].signature = kp1.sign(sighash1.as_bytes()).unwrap().as_bytes().to_vec();

    // Tx 2 maliciosa: intenta gastar el nullifier histórico ya gastado
    let branch2 = utxo_set.commitment_tree().prove_membership(0).unwrap();
    let bad_input = TxInput::new_pqc_confidential(
        anchor1,
        historical_nullifier, // nullifier ya gastado!
        branch2,
        Vec::new(),
        kp1.public_key().as_bytes().to_vec(),
    );
    let bad_tx = Transaction::new(1, vec![bad_input], vec![fee1.clone()], BlockHeight::new(0)).unwrap();

    // Coinbase válida
    let cb_in = TxInput::new_coinbase(b"valid_cb");
    let cb_out = TxOutput::new(Amount::from_allianz(5_000), hash512(b"miner"));
    let cb_tx = Transaction::new_coinbase(1, cb_in, vec![cb_out], BlockHeight::new(1)).unwrap();

    // Al aplicar el bloque con [tx1, bad_tx], tx1 se aplica, pero bad_tx falla al validar el nullifier.
    let res = BlockApplicator::apply_block(
        &mut utxo_set,
        &cb_tx,
        &[tx1, bad_tx],
        BlockHeight::new(1),
        BlockHeight::new(0),
    );
    assert!(res.is_err());

    // VERIFICACIÓN CRÍTICA DE UTX-01:
    // El nullifier histórico DEBE SEGUIR MARCADO COMO GASTADO.
    // El rollback NO debe haber llamado a unmark_spent sobre el nullifier de bad_tx!
    assert!(
        utxo_set.nullifier_set().is_spent(&historical_nullifier),
        "UTX-01 VULNERABILIDAD: El nullifier histórico fue desmarcado por error durante el rollback"
    );
    // Y el nullifier de tx1 debe haber sido revertido
    assert!(!utxo_set.nullifier_set().is_spent(&nullifier1));
}
