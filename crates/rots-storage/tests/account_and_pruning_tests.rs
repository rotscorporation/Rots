//! Pruebas para la persistencia del estado consolidado de cuentas y la poda rodante de 31 días.

use std::collections::HashMap;
use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber};
use rots_crypto_hash::hash512;
use rots_storage::{
    AccountEntry, Database, PruningPolicy, StorageError, RETENTION_BLOCKS_31_DAYS, RETENTION_DAYS_DEFAULT,
};
use rots_tx::CoinbaseBuilder;
use rots_types::{Amount, BlockHeight};

fn create_dummy_block(height_u64: u64) -> Block {
    let height = BlockHeight::new(height_u64);
    let view = ViewNumber::new(height_u64);
    let coinbase = CoinbaseBuilder::build(
        height,
        Amount::from_tokens(50).unwrap(),
        hash512(b"miner_pqc"),
        format!("nonce_{}", height_u64).as_bytes(),
    )
    .unwrap();

    let tx_merkle_root = coinbase.tx_id();

    let header = BlockHeader {
        parent_hash: hash512(format!("parent_{}", height_u64).as_bytes()),
        height,
        view,
        tx_merkle_root,
        state_root: hash512(b"state_root"),
        timestamp: 1_700_000_000 + height_u64 * 10,
        proposer: hash512(b"proposer"),
        justify_qc: QuorumCertificate {
            block_hash: hash512(b"qc_block"),
            view,
            height,
            signatures: Vec::new(),
        },
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    Block::new(header, vec![coinbase]).unwrap()
}

#[test]
fn test_pruning_policy_constants_and_threshold() {
    let policy = PruningPolicy::default();
    assert_eq!(policy.retention_blocks, 267_840);
    assert_eq!(RETENTION_DAYS_DEFAULT, 31);
    assert_eq!(RETENTION_BLOCKS_31_DAYS, 267_840);
    assert!(!policy.is_archival);

    // Altura menor a la retención no genera umbral
    assert_eq!(policy.calculate_prune_threshold(BlockHeight::new(100_000)), None);
    assert_eq!(policy.calculate_prune_threshold(BlockHeight::new(267_840)), None);

    // Altura mayor genera el umbral exacto restando 267.840 bloques
    let threshold = policy.calculate_prune_threshold(BlockHeight::new(700_000));
    assert_eq!(threshold, Some(BlockHeight::new(700_000 - 267_840)));

    // Modo archivo
    let archival = PruningPolicy::archival();
    assert!(archival.is_archival);
    assert_eq!(archival.calculate_prune_threshold(BlockHeight::new(1_000_000)), None);
}

#[test]
fn test_block_pruning_lifecycle_preserves_headers() {
    let temp_dir = std::env::temp_dir().join(format!(
        "rots_storage_prune_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db = Database::open(&temp_dir).expect("Error abriendo Database");

    // 1. Guardamos 30 bloques (alturas 0 a 29)
    for h in 0..30 {
        let block = create_dummy_block(h);
        db.put_block(&block).expect("Error guardando bloque");
    }

    // Comprobamos que el bloque 10 se puede leer completo
    let b10 = db.get_block_by_height(BlockHeight::new(10)).expect("Bloque 10 debe existir");
    assert_eq!(b10.header.height, BlockHeight::new(10));

    // 2. Podamos bloques con altura menor a 20 (dejando intactos 20 a 29)
    let custom_policy = PruningPolicy {
        retention_blocks: 10,
        prune_interval_blocks: 1,
        is_archival: false,
    };

    let report = db
        .prune_blocks(BlockHeight::new(30), &custom_policy)
        .expect("Error al ejecutar poda");

    assert_eq!(report.pruned_count, 20); // Bloques 0 a 19 podados
    assert_eq!(report.pruned_before_height, BlockHeight::new(20));

    // 3. Comprobamos que el bloque 10 ahora retorna BlockPruned
    let res = db.get_block_by_height(BlockHeight::new(10));
    match res {
        Err(StorageError::BlockPruned(h)) => assert_eq!(h, BlockHeight::new(10)),
        other => panic!("Se esperaba BlockPruned(10), se obtuvo: {:?}", other),
    }

    // 4. Su cabecera sigue disponible permanentemente
    let h10 = db
        .get_block_header_by_height(BlockHeight::new(10))
        .expect("Cabecera 10 debe seguir existiendo tras la poda");
    assert_eq!(h10.height, BlockHeight::new(10));

    // 5. Los bloques no podados (20 a 29) siguen existiendo completos
    let b25 = db.get_block_by_height(BlockHeight::new(25)).expect("Bloque 25 debe existir completo");
    assert_eq!(b25.header.height, BlockHeight::new(25));
    assert!(!db.is_block_pruned(BlockHeight::new(25)));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_account_entry_serialization_roundtrip() {
    let entry = AccountEntry::new(
        Amount::from_allianz(500_000_000_000),
        42,
        BlockHeight::new(181_440),
    );

    let bytes = entry.to_bytes();
    assert_eq!(bytes.len(), 32);

    let deserialized = AccountEntry::from_bytes(&bytes).expect("Error deserializando AccountEntry");
    assert_eq!(entry, deserialized);
}

#[test]
fn test_account_store_snapshot_and_state_root() {
    let temp_dir = std::env::temp_dir().join(format!(
        "rots_storage_account_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db = Database::open(&temp_dir).expect("Error abriendo Database");

    let mut accounts = HashMap::new();
    let addr1 = hash512(b"wallet_alice");
    let addr2 = hash512(b"wallet_bob");

    let entry1 = AccountEntry::new(Amount::from_allianz(1_000), 1, BlockHeight::new(100));
    let entry2 = AccountEntry::new(Amount::from_allianz(2_500), 5, BlockHeight::new(250));

    accounts.insert(addr1, entry1);
    accounts.insert(addr2, entry2);

    // 1. Guardar instantánea
    db.save_account_snapshot(&accounts).expect("Error guardando instantánea de cuentas");

    // 2. Cargar instantánea
    let loaded = db.load_account_snapshot().expect("Error cargando instantánea de cuentas");
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded.get(&addr1), Some(&entry1));
    assert_eq!(loaded.get(&addr2), Some(&entry2));

    // 3. Obtener cuenta individual
    db.put_account(&addr1, &entry1).unwrap();
    let single = db.get_account(&addr1).unwrap();
    assert_eq!(single, Some(entry1));

    let _ = std::fs::remove_dir_all(&temp_dir);
}
