use rots_consensus_types::{
    Block, BlockHeader, QuorumCertificate, ViewNumber,
};
use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
use rots_storage::{AtomicFile, ChainMetadata, Database, StorageError};
use rots_tx::{CoinbaseBuilder, OutPoint, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{UtxoEntry, UtxoSet};

#[test]
fn test_atomic_file_checksum_integrity_and_tamper_detection() {
    let temp_dir = std::env::temp_dir().join("rots_test_atomic");
    let file_path = temp_dir.join("test_file.dat");

    let payload = b"ROTS: maxima criptografia post-cuantica y persistencia atomica";
    AtomicFile::write_with_checksum(&file_path, payload).unwrap();

    // Lectura exitosa validando el checksum BLAKE3-512
    let read_back = AtomicFile::read_with_checksum(&file_path).unwrap();
    assert_eq!(read_back, payload);

    // Simulamos corrupción manual en disco (tamper)
    let mut raw_bytes = std::fs::read(&file_path).unwrap();
    let last = raw_bytes.len() - 1;
    raw_bytes[last] ^= 0xFF; // alteramos 1 byte
    std::fs::write(&file_path, raw_bytes).unwrap();

    // Debe ser detectado y rechazado con ChecksumMismatch
    let err = AtomicFile::read_with_checksum(&file_path);
    assert!(matches!(err, Err(StorageError::ChecksumMismatch { .. })));

    let _ = std::fs::remove_dir_all(temp_dir);
}


#[test]
fn test_database_block_and_qc_persistence() {
    let temp_dir = std::env::temp_dir().join("rots_test_db");
    let db = Database::open(&temp_dir).unwrap();

    let height = BlockHeight::new(1);
    let coinbase = CoinbaseBuilder::build(
        height,
        Amount::from_tokens(50).unwrap(),
        hash512(b"miner_pqc"),
        b"genesis_nonce",
    )
    .unwrap();

    let tx_ids = vec![coinbase.tx_id()];
    let tree = MerkleTree512::from_leaves(&tx_ids).unwrap();

    let header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height,
        view: ViewNumber::new(1),
        tx_merkle_root: tree.root(),
        state_root: Hash512::ZERO,
        timestamp: 1000,
        proposer: hash512(b"proposer"),
        justify_qc: QuorumCertificate::genesis(),
    };

    let block = Block::new(header, vec![coinbase]).unwrap();
    let block_hash = block.block_hash();

    // Guardar bloque
    db.put_block(&block).unwrap();

    // Recuperar bloque por Hash512
    let retrieved_by_hash = db.get_block_by_hash(&block_hash).unwrap();
    assert_eq!(retrieved_by_hash.block_hash(), block_hash);
    assert_eq!(retrieved_by_hash.header.height, height);

    // Recuperar bloque por Altura
    let retrieved_by_height = db.get_block_by_height(height).unwrap();
    assert_eq!(retrieved_by_height.block_hash(), block_hash);

    // Guardar y recuperar QC
    let qc = QuorumCertificate {
        block_hash,
        view: ViewNumber::new(1),
        height,
        signatures: vec![(hash512(b"val1"), vec![1, 2, 3])],
    };
    db.put_qc(&qc).unwrap();

    let retrieved_qc = db.get_qc_by_view(ViewNumber::new(1)).unwrap();
    assert_eq!(retrieved_qc.block_hash, block_hash);
    assert_eq!(retrieved_qc.signatures.len(), 1);

    // Guardar y recuperar Metadatos
    let meta = ChainMetadata {
        genesis_hash: block_hash,
        highest_height: height,
        highest_view: ViewNumber::new(1),
        highest_qc: qc,
    };
    db.save_metadata(&meta).unwrap();

    let loaded_meta = db.load_metadata().unwrap().expect("Metadatos deben existir");
    assert_eq!(loaded_meta.genesis_hash, block_hash);
    assert_eq!(loaded_meta.highest_height, height);

    let _ = std::fs::remove_dir_all(temp_dir);
}


#[test]
fn test_utxo_snapshot_persistence_and_reload() {
    let temp_dir = std::env::temp_dir().join("rots_test_utxo_snapshot");
    let _ = std::fs::remove_dir_all(&temp_dir);
    let db = Database::open(&temp_dir).unwrap();

    let mut original_set = UtxoSet::new();

    let tx_id1 = hash512(b"tx_coinbase_1");
    let outpoint1 = OutPoint::new(tx_id1, 0);
    let addr1 = hash512(b"miner_address_1");
    let entry1 = UtxoEntry::new_coinbase(
        TxOutput::new(Amount::from_tokens(100).unwrap(), addr1),
        BlockHeight::new(1),
    );
    original_set.insert(outpoint1, entry1);

    let tx_id2 = hash512(b"tx_regular_2");
    let outpoint2 = OutPoint::new(tx_id2, 1);
    let addr2 = hash512(b"user_address_2");
    let entry2 = UtxoEntry::new_regular(
        TxOutput::new(Amount::from_tokens(45).unwrap(), addr2),
        BlockHeight::new(2),
    );
    original_set.insert(outpoint2, entry2);

    let tx_id3 = hash512(b"tx_regular_3");
    let outpoint3 = OutPoint::new(tx_id3, 0);
    let addr3 = hash512(b"user_address_3");
    let entry3 = UtxoEntry::new_regular(
        TxOutput::new(Amount::from_atomic(999999), addr3),
        BlockHeight::new(5),
    );
    original_set.insert(outpoint3, entry3);

    assert_eq!(original_set.len(), 3);
    let total_circulating = original_set.total_circulating_supply();

    // Guardar snapshot en disco
    db.save_utxo_snapshot(&original_set).unwrap();

    // Cargar snapshot desde disco
    let loaded_set = db.load_utxo_snapshot().unwrap();

    // Verificar que todas las entradas y balances fueron fielmente restaurados
    assert_eq!(loaded_set.len(), 3);
    assert_eq!(loaded_set.total_circulating_supply(), total_circulating);

    let loaded_e1 = loaded_set.get(&outpoint1).expect("Entrada 1 debe existir");
    assert_eq!(loaded_e1.output.amount, Amount::from_tokens(100).unwrap());
    assert_eq!(loaded_e1.output.recipient_pubkey_hash, addr1);
    assert_eq!(loaded_e1.block_height, BlockHeight::new(1));
    assert!(loaded_e1.is_coinbase);

    let loaded_e2 = loaded_set.get(&outpoint2).expect("Entrada 2 debe existir");
    assert_eq!(loaded_e2.output.amount, Amount::from_tokens(45).unwrap());
    assert_eq!(loaded_e2.output.recipient_pubkey_hash, addr2);
    assert_eq!(loaded_e2.block_height, BlockHeight::new(2));
    assert!(!loaded_e2.is_coinbase);

    let loaded_e3 = loaded_set.get(&outpoint3).expect("Entrada 3 debe existir");
    assert_eq!(loaded_e3.output.amount, Amount::from_atomic(999999));
    assert_eq!(loaded_e3.output.recipient_pubkey_hash, addr3);
    assert_eq!(loaded_e3.block_height, BlockHeight::new(5));
    assert!(!loaded_e3.is_coinbase);

    assert_eq!(loaded_set.get_balance(&addr1), Amount::from_tokens(100).unwrap());
    assert_eq!(loaded_set.get_balance(&addr2), Amount::from_tokens(45).unwrap());
    assert_eq!(loaded_set.get_balance(&addr3), Amount::from_atomic(999999));

    let _ = std::fs::remove_dir_all(temp_dir);
}


#[test]
fn test_confidential_utxo_snapshot_persistence_and_reload() {
    use curve25519_dalek::scalar::Scalar;
    use rand_core::OsRng;
    use rots_crypto_zk::{PedersenCommitment, RangeProof};

    let mut rng = OsRng;
    let temp_dir = std::env::temp_dir().join("rots_test_confidential_utxo_snapshot");
    let _ = std::fs::remove_dir_all(&temp_dir);
    let db = Database::open(&temp_dir).unwrap();

    let mut original_set = UtxoSet::new();

    // 1. UTXO explícito tradicional
    let tx_id1 = hash512(b"tx_explicit_1");
    let outpoint1 = OutPoint::new(tx_id1, 0);
    let addr1 = hash512(b"user_addr_1");
    let entry1 = UtxoEntry::new_regular(
        TxOutput::new(Amount::from_tokens(50).unwrap(), addr1),
        BlockHeight::new(10),
    );
    original_set.insert(outpoint1, entry1);

    // 2. UTXO confidencial con compromiso de Pedersen y RangeProof de 64 bits
    let tx_id2 = hash512(b"tx_confidential_2");
    let outpoint2 = OutPoint::new(tx_id2, 1);
    let addr2 = hash512(b"user_addr_2_pqc");
    let secret_val = 12_500_000u64; // 0.125 ROTS
    let blinding = Scalar::random(&mut rng);
    let commitment = PedersenCommitment::commit(secret_val, &blinding);
    let range_proof = RangeProof::prove(secret_val, &blinding, 64, &mut rng).unwrap();

    let entry2 = UtxoEntry::new_regular(
        TxOutput::new_confidential(addr2, commitment, range_proof.clone()),
        BlockHeight::new(12),
    );
    original_set.insert(outpoint2, entry2);

    let original_state_root = original_set.state_root();
    assert_ne!(original_state_root, Hash512::ZERO);

    // 3. Persistir snapshot en disco (formato v2 con soporte confidencial)
    db.save_utxo_snapshot(&original_set).unwrap();

    // 4. Restaurar snapshot desde disco
    let loaded_set = db.load_utxo_snapshot().unwrap();

    assert_eq!(loaded_set.len(), 2);
    // Verificar que la raíz de estado Merkle Tree coincida exactamente
    assert_eq!(loaded_set.state_root(), original_state_root);

    // Verificar entrada confidencial restaurada
    let loaded_conf = loaded_set.get(&outpoint2).expect("UTXO confidencial debe existir tras reload");
    assert!(loaded_conf.output.is_confidential());
    assert_eq!(loaded_conf.output.amount, Amount::ZERO);
    assert_eq!(loaded_conf.output.recipient_pubkey_hash, addr2);
    assert_eq!(loaded_conf.block_height, BlockHeight::new(12));
    assert!(!loaded_conf.is_coinbase);

    // Comprobar que el compromiso de Pedersen se preservó de forma idéntica
    let loaded_comm = loaded_conf.output.commitment.expect("Debe poseer compromiso Pedersen");
    assert_eq!(loaded_comm, commitment);

    // Comprobar que la prueba de rango se deserializó y sigue siendo matemáticamente válida
    let loaded_rp = loaded_conf.output.range_proof.as_ref().expect("Debe poseer RangeProof");
    assert_eq!(loaded_rp.num_bits, 64);
    assert!(loaded_rp.verify(&loaded_comm).is_ok(), "La prueba de rango restaurada debe ser válida");

    let _ = std::fs::remove_dir_all(temp_dir);
}


#[test]
fn test_database_safety_state_persistence() {
    let temp_dir = std::env::temp_dir().join("rots_test_safety_db");
    let db = Database::open(&temp_dir).unwrap();

    // 1. Inicialmente no hay estado
    assert!(db.load_safety_state().unwrap().is_none());

    // 2. Guardar estado con last_voted_view y QC de génesis
    let state = rots_storage::SafetyState {
        last_voted_view: Some(ViewNumber::new(42)),
        locked_qc: QuorumCertificate::genesis(),
    };
    db.save_safety_state(&state).unwrap();

    // 3. Cargar y verificar
    let loaded = db.load_safety_state().unwrap().expect("SafetyState debe existir");
    assert_eq!(loaded.last_voted_view, Some(ViewNumber::new(42)));
    assert_eq!(loaded.locked_qc, QuorumCertificate::genesis());

    let _ = std::fs::remove_dir_all(temp_dir);
}

#[test]
fn test_codec_truncated_data_returns_err_without_panic() {
    use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber};
    use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
    use rots_storage::StorageCodec;
    use rots_tx::CoinbaseBuilder;
    use rots_types::{Amount, BlockHeight};

    // 1. Probar QuorumCertificate truncado en todos los offsets
    let qc = QuorumCertificate {
        block_hash: hash512(b"qc_test_block"),
        view: ViewNumber::new(17),
        height: BlockHeight::new(100),
        signatures: vec![
            (hash512(b"val1"), vec![1u8; 64]),
            (hash512(b"val2"), vec![2u8; 128]),
        ],
    };
    let encoded_qc = StorageCodec::encode_qc(&qc);
    for len in 0..encoded_qc.len() {
        let truncated = &encoded_qc[..len];
        let res = StorageCodec::decode_qc(truncated);
        assert!(
            res.is_err(),
            "decode_qc con datos truncados (longitud {}) debe retornar Err y no entrar en pánico",
            len
        );
    }

    // 2. Probar BlockHeader truncada en todos los offsets
    let cb = CoinbaseBuilder::build(
        BlockHeight::new(100),
        Amount::from_tokens(50).unwrap(),
        Hash512::ZERO,
        b"cb_data",
    )
    .unwrap();
    let root = MerkleTree512::from_leaves(&[cb.tx_id()]).unwrap().root();
    let header = BlockHeader {
        parent_hash: hash512(b"parent"),
        height: BlockHeight::new(100),
        view: ViewNumber::new(17),
        tx_merkle_root: root,
        state_root: hash512(b"state"),
        timestamp: 1700000000,
        proposer: hash512(b"proposer"),
        justify_qc: qc,
    };
    let encoded_header = StorageCodec::encode_header(&header);
    for len in 0..encoded_header.len() {
        let truncated = &encoded_header[..len];
        let res = StorageCodec::decode_header(truncated);
        assert!(
            res.is_err(),
            "decode_header con datos truncados (longitud {}) debe retornar Err y no entrar en pánico",
            len
        );
    }

    // 3. Probar Block completo truncado en todos los offsets
    let block = Block::new(header, vec![cb]).unwrap();
    let encoded_block = StorageCodec::encode_block(&block);
    for len in 0..encoded_block.len() {
        let truncated = &encoded_block[..len];
        let res = StorageCodec::decode_block(truncated);
        assert!(
            res.is_err(),
            "decode_block con datos truncados (longitud {}) debe retornar Err y no entrar en pánico",
            len
        );
    }
}

#[test]
fn test_pruned_utxo_snapshot_space_saving_and_state_root_preservation() {
    use curve25519_dalek::scalar::Scalar;
    use rand_core::OsRng;
    use rots_crypto_hash::hash512;
    use rots_crypto_zk::{PedersenCommitment, RangeProof};

    let dir = std::env::temp_dir().join(format!("rots_test_prune_{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    let _ = std::fs::remove_dir_all(&dir);
    let db = Database::open(&dir).unwrap();
    let mut rng = OsRng;

    let mut set = UtxoSet::new();

    // Crear 5 UTXOs confidenciales con RangeProofs de 64 bits
    for i in 0..5 {
        let tx_id = hash512(format!("tx_prune_test_{i}").as_bytes());
        let outpoint = OutPoint::new(tx_id, 0);
        let addr = hash512(format!("user_addr_{i}").as_bytes());
        let secret_val = ((i as u64) + 1) * 1_000_000u64;
        let blinding = Scalar::random(&mut rng);
        let commitment = PedersenCommitment::commit(secret_val, &blinding);
        let range_proof = RangeProof::prove(secret_val, &blinding, 64, &mut rng).unwrap();

        let entry = UtxoEntry::new_regular(
            TxOutput::new_confidential(addr, commitment, range_proof),
            BlockHeight::new(10),
        );
        set.insert(outpoint, entry);
    }

    let original_state_root = set.state_root();

    // 1. Guardar snapshot completo no podado y medir tamanio
    db.save_utxo_snapshot(&set).unwrap();
    let full_size = std::fs::metadata(dir.join("state").join("utxo_set.snapshot")).unwrap().len();

    // 2. Guardar snapshot podado y medir tamanio
    db.save_utxo_snapshot_pruned(&set).unwrap();
    let pruned_size = std::fs::metadata(dir.join("state").join("utxo_set.snapshot")).unwrap().len();

    // El snapshot podado debe ser significativamente menor
    assert!(
        pruned_size < full_size,
        "Snapshot podado ({pruned_size} bytes) debe ser menor que el completo ({full_size} bytes)"
    );

    // 3. Cargar snapshot podado y verificar que state_root es IDENTICO
    let loaded_set = db.load_utxo_snapshot().unwrap();
    assert_eq!(loaded_set.len(), 5);
    assert_eq!(
        loaded_set.state_root(),
        original_state_root,
        "El state_root tras la poda debe ser estrictamente identico al original"
    );

    // 4. Verificar que cada UTXO cargado retiene su compromiso de Pedersen para balances homomorficos
    for (_op, entry) in loaded_set.iter() {
        assert!(entry.output.commitment.is_some());
        assert!(entry.output.range_proof.is_none());
    }

    let _ = std::fs::remove_dir_all(&dir);
}
