use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_zk::{MerkleBranch, PedersenCommitment, PqcNullifier, RangeProof};
use rots_tx::{CoinbaseBuilder, OutPoint, Transaction, TxError, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};

#[test]
fn test_transaction_creation_and_txid() {
    let dummy_tx_id = hash512(b"tx_origen");
    let outpoint = OutPoint::new(dummy_tx_id, 0);

    let input = TxInput::new(outpoint, vec![1, 2, 3], vec![4, 5, 6]);
    let output = TxOutput::new(Amount::from_tokens(10).unwrap(), hash512(b"destinatario"));

    let tx = Transaction::new(1, vec![input], vec![output], BlockHeight::new(0)).unwrap();

    assert!(!tx.is_coinbase());
    assert_eq!(tx.inputs.len(), 1);
    assert_eq!(tx.outputs.len(), 1);

    let id1 = tx.tx_id();
    let id2 = tx.tx_id();
    assert_eq!(id1, id2, "El TxId debe ser determinista");
    assert!(!id1.is_zero());
}

#[test]
fn test_sighash_calculation() {
    let outpoint = OutPoint::new(hash512(b"origen"), 0);
    let input = TxInput::new(outpoint, vec![], vec![1, 2, 3]);
    let output = TxOutput::new(Amount::from_tokens(5).unwrap(), hash512(b"dest"));

    let tx = Transaction::new(1, vec![input], vec![output], BlockHeight::new(0)).unwrap();

    let sighash = tx.sighash(0).unwrap();
    assert_eq!(sighash.as_bytes().len(), 64);

    // Fuera de rango
    let err = tx.sighash(1);
    assert!(matches!(err, Err(TxError::InputIndexOutOfBounds { .. })));
}

#[test]
fn test_coinbase_construction() {
    let height = BlockHeight::new(100);
    let reward = Amount::from_tokens(50).unwrap();
    let miner = hash512(b"minero_pqc");

    let coinbase = CoinbaseBuilder::build(height, reward, miner, b"bloque 100").unwrap();

    assert!(coinbase.is_coinbase());
    assert_eq!(coinbase.outputs.len(), 1);
    assert_eq!(coinbase.outputs[0].amount, reward);
    assert_eq!(coinbase.outputs[0].recipient_pubkey_hash, miner);
}

#[test]
fn test_invalid_transactions_rejected() {
    let valid_out = TxOutput::new(Amount::from_tokens(1).unwrap(), Hash512::ZERO);

    // Sin entradas
    let res = Transaction::new(1, vec![], vec![valid_out], BlockHeight::new(0));
    assert_eq!(res, Err(TxError::NoInputs));

    // Sin salidas
    let valid_in = TxInput::new(OutPoint::null(), vec![], vec![]);
    let res = Transaction::new(1, vec![valid_in.clone()], vec![], BlockHeight::new(0));
    assert_eq!(res, Err(TxError::NoOutputs));

    // Salida con monto cero
    let zero_out = TxOutput::new(Amount::ZERO, Hash512::ZERO);
    let res = Transaction::new(1, vec![valid_in], vec![zero_out], BlockHeight::new(0));
    assert_eq!(res, Err(TxError::InvalidOutputAmount));
}

#[test]
fn test_transaction_segregated_witness_non_malleability() {
    let dummy_tx_id = hash512(b"tx_padre");
    let outpoint = OutPoint::new(dummy_tx_id, 0);

    // Transacción original con su firma PQC original
    let original_signature = vec![0x11, 0x22, 0x33, 0x44];
    let public_key = vec![0xaa, 0xbb, 0xcc];
    let input1 = TxInput::new(outpoint, original_signature, public_key.clone());
    let output = TxOutput::new(Amount::from_tokens(10).unwrap(), hash512(b"destinatario"));

    let tx_original =
        Transaction::new(1, vec![input1], vec![output.clone()], BlockHeight::new(0)).unwrap();
    let original_tx_id = tx_original.tx_id();
    let original_wtxid = tx_original.wtxid();

    // Simulamos un atacante / nodo intermediario que malea los bytes de la firma
    // (ej. alterando padding o formato no canónico de la firma post-cuántica)
    let malleated_signature = vec![0x11, 0x22, 0x33, 0x44, 0x00, 0xff];
    let input2_malleated = TxInput::new(outpoint, malleated_signature, public_key);
    let tx_malleated =
        Transaction::new(1, vec![input2_malleated], vec![output], BlockHeight::new(0)).unwrap();
    let malleated_tx_id = tx_malleated.tx_id();
    let malleated_wtxid = tx_malleated.wtxid();

    // 1. El TxId DEBE ser exactamente idéntico: segregación del testigo (Segregated Witness)
    assert_eq!(
        original_tx_id, malleated_tx_id,
        "La maleación de firmas no debe alterar el TxId bajo arquitectura SegWit"
    );

    // 2. El wtxid DEBE variar para capturar criptográficamente la diferencia en los testigos
    assert_ne!(
        original_wtxid, malleated_wtxid,
        "El wtxid sí debe variar al modificarse los datos de testigo"
    );

    // 3. Verificamos que base_size excluya los testigos y size_bytes los incluya
    assert!(tx_original.base_size() < tx_original.size_bytes());
}

#[test]
fn test_confidential_transaction_serialization_roundtrip() {
    use rots_crypto_zk::Scalar;
    use rand_core::OsRng;
    use rots_crypto_zk::{ExcessSignature, PedersenCommitment, RangeProof};

    let mut rng = OsRng;
    let dummy_tx_id = hash512(b"tx_zk_origin");
    let outpoint = OutPoint::new(dummy_tx_id, 0);

    let input = TxInput::new(outpoint, vec![1, 2, 3], vec![4, 5, 6]);

    // Crear salida confidencial
    let value = 500u64;
    let blinding = Scalar::random(&mut rng);
    let commitment = PedersenCommitment::commit(value, &blinding);
    let range_proof = RangeProof::prove(value, &blinding, 16, &mut rng).unwrap();
    let confidential_output = TxOutput::new_confidential(
        hash512(b"dest_confidential"),
        commitment,
        range_proof,
    );
    assert!(confidential_output.is_confidential());
    assert!(confidential_output.is_valid_amount());

    // Firma de exceso ZK STARK
    let excess_sig = ExcessSignature::sign_balance(
        &[PedersenCommitment::commit(500u128, &blinding)],
        &[commitment],
        0,
        &[500],
        &[blinding],
        &[500],
        &[blinding],
        b"ROTS-TX-SIGHASH-EXCESS",
    )
    .unwrap();

    let tx = Transaction::new_confidential(
        1,
        vec![input],
        vec![confidential_output],
        BlockHeight::new(0),
        excess_sig,
    )
    .unwrap();

    assert!(tx.is_confidential());

    // Serializar con testigos
    let raw_bytes = tx.to_bytes_with_witness();

    // Deserializar con testigos
    let (decoded_tx, read_bytes) = Transaction::from_bytes_with_witness(&raw_bytes).unwrap();
    assert_eq!(read_bytes, raw_bytes.len());
    assert_eq!(decoded_tx.tx_id(), tx.tx_id());
    assert_eq!(decoded_tx.wtxid(), tx.wtxid());
    assert!(decoded_tx.is_confidential());
    assert_eq!(decoded_tx.outputs[0].commitment, tx.outputs[0].commitment);
    assert_eq!(decoded_tx.outputs[0].range_proof, tx.outputs[0].range_proof);
    assert_eq!(decoded_tx.excess_signature, tx.excess_signature);
}

#[test]
fn test_transaction_public_key_deduplication() {
    let dummy_tx_id = hash512(b"tx_multi_input");
    let large_pqc_key = vec![0x42u8; 2592]; // Simulación de clave pública ML-DSA-87 (2.592 bytes)

    let input0 = TxInput::new(OutPoint::new(dummy_tx_id, 0), vec![1; 64], large_pqc_key.clone());
    let input1 = TxInput::new(OutPoint::new(dummy_tx_id, 1), vec![2; 64], large_pqc_key.clone());
    let input2 = TxInput::new(OutPoint::new(dummy_tx_id, 2), vec![3; 64], large_pqc_key.clone());

    let output = TxOutput::new(Amount::from_tokens(10).unwrap(), hash512(b"dest"));

    let tx = Transaction::new(1, vec![input0, input1, input2], vec![output], BlockHeight::new(0)).unwrap();
    assert_eq!(tx.inputs.len(), 3);

    let raw_bytes = tx.to_bytes_with_witness();

    // Sin deduplicación pesaría al menos: 3 * (68 + 4 + 64 + 4 + 2592 + 4) = 3 * 2736 = 8.208 bytes
    // Con deduplicación: entrada 0 tiene 2.592 B, pero entradas 1 y 2 solo tienen un tag de 4 bytes.
    // Ahorro esperado: 2 * (2592 - 0) = 5.184 bytes menos!
    let _expected_max_size = 4 + 4 + (3 * (68 + 4 + 64 + 4)) + 2592 + 4 + 4 + (1 * 80) + 8 + 1 + 50;
    assert!(raw_bytes.len() < 3500, "El tamaño ({}) debe estar fuertemente comprimido (< 3500 B)", raw_bytes.len());

    let (decoded, read_bytes) = Transaction::from_bytes_with_witness(&raw_bytes).unwrap();
    assert_eq!(read_bytes, raw_bytes.len());
    assert_eq!(decoded.inputs.len(), 3);

    // Todas las entradas deben haber reconstruido la clave completa
    assert_eq!(decoded.inputs[0].public_key, large_pqc_key);
    assert_eq!(decoded.inputs[1].public_key, large_pqc_key);
    assert_eq!(decoded.inputs[2].public_key, large_pqc_key);

    assert_eq!(decoded.tx_id(), tx.tx_id());
}

#[test]
fn test_vuln_utxo_02_pqc_serialization_roundtrip_not_coinbase() {
    let nullifier = PqcNullifier::from_bytes([77u8; 64]);
    let anchor_root = hash512(b"anchor_root_val");
    let branch = MerkleBranch::new(42, vec![hash512(b"sibling"); 32]).unwrap();

    let input = TxInput::new_pqc_confidential(
        anchor_root,
        nullifier,
        branch.clone(),
        vec![1, 2, 3],
        vec![4, 5, 6],
    );

    let pqc_comm = hash512(b"pqc_comm_1");
    let kem_ct = vec![99u8; 1568];
    let enc_payload = vec![88u8; 80];
    let output = TxOutput::new_pqc_confidential(
        kem_ct.clone(),
        pqc_comm,
        enc_payload.clone(),
        hash512(b"dest_pqc"),
    );

    let tx = Transaction::new(1, vec![input], vec![output], BlockHeight::new(10)).unwrap();

    // Verify it is NOT coinbase despite previous_outpoint being null
    assert!(!tx.is_coinbase());
    assert!(tx.is_pqc_confidential());

    let raw_bytes = tx.to_bytes_with_witness();
    let (decoded, read_bytes) = Transaction::from_bytes_with_witness(&raw_bytes).unwrap();
    assert_eq!(read_bytes, raw_bytes.len());
    assert_eq!(decoded.tx_id(), tx.tx_id());

    // CRITICAL: decoded must NOT be coinbase
    assert!(!decoded.is_coinbase());
    assert!(decoded.is_pqc_confidential());

    // Check input fields
    let dec_in = &decoded.inputs[0];
    assert_eq!(dec_in.nullifier, Some(nullifier));
    assert_eq!(dec_in.anchor_root, Some(anchor_root));
    assert_eq!(dec_in.merkle_branch, Some(branch));

    // Check output fields
    let dec_out = &decoded.outputs[0];
    assert_eq!(dec_out.kem_ciphertext, Some(kem_ct));
    assert_eq!(dec_out.pqc_commitment, Some(pqc_comm));
    assert_eq!(dec_out.encrypted_payload, Some(enc_payload));
}

#[test]
fn test_vuln_utxo_04_sighash_pedersen_and_range_proof_binding() {
    use rots_crypto_zk::Scalar;
    use rand_core::OsRng;
    let mut rng = OsRng;
    let outpoint = OutPoint::new(hash512(b"origen"), 0);
    let input = TxInput::new(outpoint, vec![], vec![1, 2, 3]);

    let r1 = Scalar::random(&mut rng);
    let comm1 = PedersenCommitment::commit(100u64, &r1);
    let proof1 = RangeProof::prove(100u64, &r1, 64, &mut rng).unwrap();

    let output1 = TxOutput::new_confidential(hash512(b"dest"), comm1, proof1.clone());
    let tx1 = Transaction::new(1, vec![input.clone()], vec![output1], BlockHeight::new(0)).unwrap();
    let sighash1 = tx1.sighash(0).unwrap();

    // Altered commitment
    let r2 = Scalar::random(&mut rng);
    let comm2 = PedersenCommitment::commit(200u64, &r2);
    let output2 = TxOutput::new_confidential(hash512(b"dest"), comm2, proof1);
    let tx2 = Transaction::new(1, vec![input.clone()], vec![output2], BlockHeight::new(0)).unwrap();
    let sighash2 = tx2.sighash(0).unwrap();

    assert_ne!(sighash1, sighash2, "Modifying Pedersen commitment MUST alter sighash");

    // Altered range proof
    let proof2 = RangeProof::prove(200u64, &r2, 64, &mut rng).unwrap();
    let output3 = TxOutput::new_confidential(hash512(b"dest"), comm1, proof2);
    let tx3 = Transaction::new(1, vec![input], vec![output3], BlockHeight::new(0)).unwrap();
    let sighash3 = tx3.sighash(0).unwrap();

    assert_ne!(sighash1, sighash3, "Modifying RangeProof MUST alter sighash");
}

#[test]
fn test_vuln_utxo_05_confidential_output_amount_must_be_zero() {
    use rots_crypto_zk::Scalar;
    use rand_core::OsRng;
    let mut rng = OsRng;
    let r = Scalar::random(&mut rng);
    let comm = PedersenCommitment::commit(100u64, &r);
    let proof = RangeProof::prove(100u64, &r, 64, &mut rng).unwrap();

    let mut out = TxOutput::new_confidential(hash512(b"dest"), comm, proof);
    assert!(out.is_valid_amount(), "Valid confidential output with Amount::ZERO");

    // Violate invariant: set amount > 0 on confidential output
    out.amount = Amount::from_allianz(100);
    assert!(!out.is_valid_amount(), "Confidential output with amount > 0 MUST be invalid");

    // PQC output invariant
    let mut pqc_out = TxOutput::new_pqc_confidential(
        vec![1u8; 1568],
        hash512(b"comm"),
        vec![2u8; 80],
        hash512(b"dest"),
    );
    assert!(pqc_out.is_valid_amount(), "Valid PQC confidential output with Amount::ZERO");
    pqc_out.amount = Amount::from_allianz(500);
    assert!(!pqc_out.is_valid_amount(), "PQC confidential output with amount > 0 MUST be invalid");
}

#[test]
fn test_output_rejects_partial_zk_pqc_fields_and_coinbase_excess_sig() {
    use rots_crypto_zk::Scalar;
    use rand_core::OsRng;
    let mut rng = OsRng;
    let r = Scalar::random(&mut rng);
    let comm = PedersenCommitment::commit(100u64, &r);
    let proof = RangeProof::prove(100u64, &r, 64, &mut rng).unwrap();

    // 1. PQC dual-binding con commitment Pedersen pero SIN range_proof debe ser rechazado
    let missing_rp = TxOutput {
        amount: Amount::ZERO,
        recipient_pubkey_hash: hash512(b"dest"),
        commitment: Some(comm),
        range_proof: None,
        kem_ciphertext: Some(vec![1u8; 1568]),
        pqc_commitment: Some(hash512(b"comm")),
        encrypted_payload: Some(vec![2u8; 80]),
    };
    assert!(!missing_rp.is_valid_amount());

    // 2. RangeProof huérfana sin PedersenCommitment debe ser rechazada
    let orphan_rp = TxOutput {
        amount: Amount::from_allianz(100),
        recipient_pubkey_hash: hash512(b"dest"),
        commitment: None,
        range_proof: Some(proof),
        kem_ciphertext: None,
        pqc_commitment: None,
        encrypted_payload: None,
    };
    assert!(!orphan_rp.is_valid_amount());

    // 3. kem_ciphertext parcial sin encrypted_payload debe ser rechazado
    let partial_pqc = TxOutput {
        amount: Amount::ZERO,
        recipient_pubkey_hash: hash512(b"dest"),
        commitment: None,
        range_proof: None,
        kem_ciphertext: Some(vec![1u8; 1568]),
        pqc_commitment: Some(hash512(b"comm")),
        encrypted_payload: None,
    };
    assert!(!partial_pqc.is_valid_amount());

    // 4. Transacción Coinbase serializada portando excess_signature (tag == 1) debe ser rechazada
    let cb = Transaction::new_coinbase(
        1,
        TxInput::new_coinbase(b"cb_test"),
        vec![TxOutput::new(Amount::from_allianz(1000), hash512(b"miner"))],
        BlockHeight::new(1),
    )
    .unwrap();
    let mut bytes = cb.to_bytes_with_witness();
    // Reemplazar el byte final tag=0 por tag=1 + 64 bytes de excess_signature falsa
    assert_eq!(*bytes.last().unwrap(), 0u8);
    *bytes.last_mut().unwrap() = 1u8;
    bytes.extend_from_slice(&[0x55u8; 64]);
    assert!(Transaction::from_bytes_with_witness(&bytes).is_err());
}

#[test]
fn test_aud9_a01_zero_prev_tx_id_pk_inheritance_respects_witness_mem_limit() {
    // Construir bytes de una transacción con inputs[0].public_key = 8192 bytes
    // y 1100 entradas secundarias con prev_tx_id = ZERO y pk_raw = 0 (~9 MiB heredados > 8 MiB límite).
    let mut raw = Vec::new();
    raw.extend_from_slice(&1u32.to_le_bytes()); // version
    let num_inputs: u32 = 1100;
    raw.extend_from_slice(&num_inputs.to_le_bytes());

    // Entrada 0 con clave pública de 8192 bytes
    raw.extend_from_slice(hash512(b"tx0").as_bytes()); // prev_tx_id (64B)
    raw.extend_from_slice(&0u32.to_le_bytes()); // prev_index
    raw.extend_from_slice(&0u32.to_le_bytes()); // sig_len = 0
    raw.extend_from_slice(&8192u32.to_le_bytes()); // pk_len = 8192
    raw.extend_from_slice(&vec![0xABu8; 8192]); // public_key
    raw.extend_from_slice(&u32::MAX.to_le_bytes()); // sequence
    raw.push(0u8); // has_nullifier = 0
    raw.push(0u8); // has_anchor_root = 0
    raw.push(0u8); // has_merkle = 0
    raw.push(0u8); // has_stealth_opening = 0

    // 1099 entradas secundarias con prev_tx_id = ZERO y pk_raw = 0
    for _ in 1..num_inputs {
        raw.extend_from_slice(&[0u8; 64]); // prev_tx_id = ZERO
        raw.extend_from_slice(&0u32.to_le_bytes()); // prev_index
        raw.extend_from_slice(&0u32.to_le_bytes()); // sig_len = 0
        raw.extend_from_slice(&0u32.to_le_bytes()); // pk_raw = 0 (hereda inputs[0].public_key)
        raw.extend_from_slice(&u32::MAX.to_le_bytes()); // sequence
        raw.push(0u8); // has_nullifier
        raw.push(0u8); // has_anchor_root
        raw.push(0u8); // has_merkle
        raw.push(0u8); // has_stealth_opening
    }

    // 1 salida válida
    raw.extend_from_slice(&1u32.to_le_bytes());
    raw.extend_from_slice(&1000u128.to_le_bytes());
    raw.extend_from_slice(hash512(b"dest").as_bytes());
    raw.push(0u8); // no commitment
    raw.push(0u8); // no range proof
    raw.push(0u8); // no pqc stealth
    raw.extend_from_slice(&0u64.to_le_bytes()); // lock_time
    raw.push(0u8); // no excess

    let err = Transaction::from_bytes_with_witness(&raw)
        .expect_err("AUD9-A01: Debe rechazarse la herencia masiva de clave pública que excede 8 MiB");
    assert!(
        format!("{err}").contains("anti-OOM"),
        "Error esperado de límite anti-OOM, recibido: {err}"
    );
}

#[test]
fn test_aud9_b03_compact_tx_rejects_non_canonical_varint_and_flags() {
    use rots_tx::{CompactBatchTx, CompactInputRef, CompactRecipient};

    let valid = CompactBatchTx {
        input_ref: CompactInputRef::new(10, 1, 0),
        sender_account_id: 5,
        leaf_index: 2,
        msg_nonce: 0,
        recipient: CompactRecipient::AccountId(7),
        amount: 1000,
        fee: 10,
        has_change: false,
        lock_time: 0,
    };
    let canonical = valid.to_bytes();
    assert!(CompactBatchTx::from_bytes(&canonical).is_ok());

    // 1. Varint u64 sobre-codificado: reemplazar msg_nonce (0x00) por [0x80, 0x00]
    let mut bad_varint = canonical.clone();
    // layout: 1B flags + CompactInputRef::SERIALIZED_LEN + 1B sender(5) + 1B leaf(2) + 1B nonce(0)
    let nonce_idx = 1 + CompactInputRef::SERIALIZED_LEN + 2;
    assert_eq!(bad_varint[nonce_idx], 0x00);
    bad_varint[nonce_idx] = 0x80;
    bad_varint.insert(nonce_idx + 1, 0x00);
    assert!(
        CompactBatchTx::from_bytes(&bad_varint).is_err(),
        "AUD9-B03: Varint u64 sobre-codificado debe ser rechazado"
    );

    // 2. FLAG_HAS_LOCK_TIME (0x04) activo con lock_time == 0
    let mut bad_lock = canonical.clone();
    bad_lock[0] |= 0x04;
    bad_lock.push(0x00);
    assert!(
        CompactBatchTx::from_bytes(&bad_lock).is_err(),
        "AUD9-B03: FLAG_HAS_LOCK_TIME con valor 0 debe ser rechazado"
    );

    // 3. FLAG_HAS_SHARD_ID (0x08) activo con shard_id == 0
    let mut bad_shard = Vec::new();
    bad_shard.push(0x08); // FLAG_HAS_SHARD_ID
    bad_shard.extend_from_slice(&CompactInputRef::new_in_shard(0, 10, 1, 0).to_bytes_v2());
    bad_shard.extend_from_slice(&canonical[1 + CompactInputRef::SERIALIZED_LEN..]);
    assert!(
        CompactBatchTx::from_bytes(&bad_shard).is_err(),
        "AUD9-B03: FLAG_HAS_SHARD_ID con shard_id=0 debe ser rechazado"
    );
}
