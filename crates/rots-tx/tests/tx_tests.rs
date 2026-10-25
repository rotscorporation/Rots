use rots_crypto_hash::{hash512, Hash512};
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
    use curve25519_dalek::scalar::Scalar;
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

    // Firma de exceso ZK
    let excess_sig = ExcessSignature::sign(&blinding, b"ROTS-TX-SIGHASH-EXCESS", &mut rng);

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
