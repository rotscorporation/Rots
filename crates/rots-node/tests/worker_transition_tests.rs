use std::sync::{Arc, Mutex};
use rots_consensus_bft::BftEngine;
use rots_consensus_types::{ValidatorInfo, ValidatorSet, Vote};
use rots_crypto_hash::hash512;
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_mempool::{Mempool, MempoolConfig};
use rots_node::cluster::consensus_worker::ConsensusWorker;
use rots_node::cluster::genesis::ClusterGenesis;
use rots_storage::Database;
use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::UtxoEntry;

#[test]
fn test_consensus_worker_state_transition_and_mempool_cleanup_on_commit() {
    let temp_dir = std::env::temp_dir().join("rots_test_worker_state_transition");
    let _ = std::fs::remove_dir_all(&temp_dir);

    let db = Database::open(&temp_dir).expect("Fallo al abrir base de datos");
    ClusterGenesis::init_database(&db).expect("Fallo al inicializar bloque Génesis");

    // Generamos 4 validadores para el comité BFT (N = 3f + 1 = 4, quórum > 2/3 = 3)
    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let kp2 = MlDsa87KeyPair::generate().unwrap();
    let kp3 = MlDsa87KeyPair::generate().unwrap();

    let v0 = ValidatorInfo {
        validator_id: hash512(kp0.public_key().as_bytes()),
        public_key: kp0.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let v1 = ValidatorInfo {
        validator_id: hash512(kp1.public_key().as_bytes()),
        public_key: kp1.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let v2 = ValidatorInfo {
        validator_id: hash512(kp2.public_key().as_bytes()),
        public_key: kp2.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let v3 = ValidatorInfo {
        validator_id: hash512(kp3.public_key().as_bytes()),
        public_key: kp3.public_key().as_bytes().to_vec(),
        weight: 1,
    };

    let val_set = ValidatorSet::new(vec![v0.clone(), v1.clone(), v2.clone(), v3.clone()]).unwrap();
    assert_eq!(val_set.quorum_threshold(), 3);

    // Creamos el estado inicial UTXO y fondeamos a un usuario con 100 ROTS
    let user_kp = MlDsa87KeyPair::generate().unwrap();
    let user_addr = hash512(user_kp.public_key().as_bytes());

    let initial_tx_id = hash512(b"funded_genesis_tx");
    let funding_outpoint = OutPoint::new(initial_tx_id, 0);
    let funding_entry = UtxoEntry::new_regular(
        TxOutput::new(Amount::from_tokens(100).unwrap(), user_addr),
        BlockHeight::GENESIS,
    );

    let mut utxo_set = db
        .load_utxo_snapshot()
        .expect("Fallo al cargar snapshot UTXO");
    utxo_set.insert(funding_outpoint, funding_entry);
    db.save_utxo_snapshot(&utxo_set).unwrap();

    let db_arc = Arc::new(Mutex::new(db));
    let utxo_arc = Arc::new(Mutex::new(utxo_set));
    let mempool_arc = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let total_emission_blocks = BlockHeight::new(382_665_600);

    // Inicializamos el motor BFT para el validador 1 (Líder en vista 1: 1 % 4 = 1)
    let engine1 = BftEngine::new(val_set.clone(), kp1);
    let mut worker1 = ConsensusWorker::new(
        engine1,
        Arc::clone(&db_arc),
        Arc::clone(&utxo_arc),
        Arc::clone(&mempool_arc),
        total_emission_blocks,
    );

    // Construimos una transacción válida firmada por el usuario: transfiere 40 ROTS a un receptor
    let recipient_addr = hash512(b"recipient_pqc_address");
    let tx_to_spend = {
        let input = TxInput::new(
            funding_outpoint,
            Vec::new(),
            user_kp.public_key().as_bytes().to_vec(),
        );

        let out_transfer = TxOutput::new(Amount::from_tokens(40).unwrap(), recipient_addr);
        let out_change = TxOutput::new(Amount::from_tokens(59).unwrap(), user_addr); // 1 ROTS de comisión

        let unsigned_tx = Transaction::new(
            Transaction::CURRENT_VERSION,
            vec![input],
            vec![out_transfer, out_change],
            BlockHeight::GENESIS,
        )
        .unwrap();

        let sighash = unsigned_tx.sighash(0).unwrap();
        let sig = user_kp.sign(sighash.as_bytes()).unwrap();

        let mut signed_inputs = unsigned_tx.inputs.clone();
        signed_inputs[0].signature = sig.as_bytes().to_vec();

        Transaction::new(
            Transaction::CURRENT_VERSION,
            signed_inputs,
            unsigned_tx.outputs.clone(),
            BlockHeight::GENESIS,
        )
        .unwrap()
    };

    let user_tx_id = tx_to_spend.tx_id();

    // Insertamos la transacción en la mempool
    let inserted_id = worker1
        .insert_mempool_tx(tx_to_spend.clone(), 1000)
        .expect("Transacción debe ser aceptada en mempool");
    assert_eq!(inserted_id, user_tx_id);
    assert_eq!(mempool_arc.lock().unwrap().len(), 1);

    // --- RONDA 1 (Vista 1): Validador 1 es líder ---
    assert!(worker1.is_current_leader());
    let (block1, _my_vote1) = worker1
        .propose_and_vote(1001)
        .expect("Validador 1 propone bloque 1");

    assert_eq!(block1.header.height, BlockHeight::new(1));
    assert_eq!(block1.transactions.len(), 2); // Coinbase + Tx del usuario
    assert_ne!(block1.header.state_root, rots_crypto_hash::Hash512::ZERO);

    // Firmamos votos de los validadores 0 y 2 para el Bloque 1
    let digest1 = Vote::compute_digest(&block1.block_hash(), block1.header.view, block1.header.height);

    let vote0 = Vote {
        block_hash: block1.block_hash(),
        view: block1.header.view,
        height: block1.header.height,
        voter: v0.validator_id,
        signature: kp0.sign(digest1.as_bytes()).unwrap().as_bytes().to_vec(),
    };

    let vote2 = Vote {
        block_hash: block1.block_hash(),
        view: block1.header.view,
        height: block1.header.height,
        voter: v2.validator_id,
        signature: kp2.sign(digest1.as_bytes()).unwrap().as_bytes().to_vec(),
    };

    assert!(worker1.handle_vote(vote0).unwrap().is_none());
    let qc1 = worker1
        .handle_vote(vote2)
        .unwrap()
        .expect("Quórum de 3 votos alcanzado: QC1 generado");
    assert_eq!(qc1.block_hash, block1.block_hash());

    // En este punto, Bloque 1 tiene QC1 pero NO ha sido committed aún (espera Bloque 2)
    assert_eq!(worker1.last_committed_height, BlockHeight::GENESIS);
    assert_eq!(mempool_arc.lock().unwrap().len(), 1);

    // --- RONDA 2 (Vista 2): Validador 2 es líder (2 % 4 = 2) ---
    // Creamos motor BFT para Validador 2 y proponemos Bloque 2 justificando a Bloque 1
    let mut engine2 = BftEngine::new(val_set.clone(), kp2);
    engine2.state.add_block(block1.clone());
    engine2.state.highest_qc = qc1.clone();
    engine2.safety.update_locked_qc(&qc1).unwrap();
    engine2.pacemaker.advance_to(qc1.view.next());
    assert_eq!(engine2.pacemaker.current_view().as_u64(), 2);

    let mempool2 = Mempool::new(MempoolConfig::default());
    let crlist = rots_mempool::InclusionList::default();

    // Validador 2 propone Bloque 2 calculando el state_root real sobre el bloque ancestro (Bloque 1)
    let speculative_before_b2 = worker1.compute_speculative_utxo_state(&block1.block_hash()).unwrap();
    let block2 = engine2
        .propose_block_with_utxo(
            BlockHeight::new(2),
            total_emission_blocks,
            1003,
            &mempool2,
            &crlist,
            2_000_000,
            Some(&speculative_before_b2),
        )
        .expect("Validador 2 propone bloque 2");

    assert_eq!(block2.header.parent_hash, block1.block_hash());
    assert_ne!(block2.header.state_root, rots_crypto_hash::Hash512::ZERO);

    // Validador 1 recibe y valida la propuesta de Bloque 2
    let _b2_vote1 = worker1
        .handle_proposal(&block2)
        .expect("Validador 1 valida y vota por Bloque 2");

    // Votos de validador 0 y 2 para Bloque 2
    let digest2 = Vote::compute_digest(&block2.block_hash(), block2.header.view, block2.header.height);

    let b2_vote0 = Vote {
        block_hash: block2.block_hash(),
        view: block2.header.view,
        height: block2.header.height,
        voter: v0.validator_id,
        signature: kp0.sign(digest2.as_bytes()).unwrap().as_bytes().to_vec(),
    };

    let b2_vote2 = Vote {
        block_hash: block2.block_hash(),
        view: block2.header.view,
        height: block2.header.height,
        voter: v2.validator_id,
        signature: engine2.my_keypair.sign(digest2.as_bytes()).unwrap().as_bytes().to_vec(),
    };

    // Validador 1 procesa votos para Bloque 2:
    // El voto propio (b2_vote1) ya fue emitido y registrado internamente en handle_proposal.
    assert!(worker1.handle_vote(b2_vote0).unwrap().is_none());

    // Al recibir el voto de v2 (3er voto en total: v1 + v0 + v2), se alcanza quórum supermayoritario y se genera QC2,
    // comprometiendo irrevocablemente el Bloque 1 (2-chain commit)
    let qc2_opt = worker1.handle_vote(b2_vote2).unwrap();
    assert!(qc2_opt.is_some(), "QC2 debe generarse");

    // =========================================================================
    // VERIFICACIÓN INTEGRAL DE LA TRANSICIÓN DE ESTADO TRAS EL COMMIT
    // =========================================================================

    // 1. La altura comprometida debe haber avanzado a 1
    assert_eq!(worker1.last_committed_height, BlockHeight::new(1));

    // 2. La transacción minada DEBE haber sido eliminada de la mempool
    assert_eq!(
        mempool_arc.lock().unwrap().len(),
        0,
        "La mempool debe quedar limpia tras el commit del bloque"
    );

    // 3. El estado UTXO en memoria DEBE haber consumido la entrada previa y creado las nuevas salidas
    {
        let utxo = utxo_arc.lock().unwrap();
        assert!(
            !utxo.contains(&funding_outpoint),
            "La entrada de 100 ROTS gastada DEBE haber sido consumida del estado UTXO"
        );
        assert_eq!(
            utxo.get_balance(&recipient_addr),
            Amount::from_tokens(40).unwrap(),
            "El destinatario debe tener acreditados 40 ROTS"
        );
        assert_eq!(
            utxo.get_balance(&user_addr),
            Amount::from_tokens(59).unwrap(),
            "El usuario debe tener acreditado el vuelto de 59 ROTS"
        );
        // Minero de Bloque 1 recibió subsidio + 1 ROTS de comisión
        assert!(
            utxo.get_balance(&v1.validator_id) > Amount::ZERO,
            "El validador proponente debe haber recibido la recompensa Coinbase"
        );
    }

    // 4. La instantánea en disco DEBE reflejar exactamente los mismos saldos que la memoria
    {
        let db_lock = db_arc.lock().unwrap();
        let disk_utxo = db_lock.load_utxo_snapshot().expect("Carga de snapshot");
        assert!(!disk_utxo.contains(&funding_outpoint));
        assert_eq!(disk_utxo.get_balance(&recipient_addr), Amount::from_tokens(40).unwrap());
        assert_eq!(disk_utxo.get_balance(&user_addr), Amount::from_tokens(59).unwrap());

        // Metadatos de la cadena deben estar actualizados en disco
        let meta = db_lock.load_metadata().unwrap().expect("Metadatos en disco");
        assert_eq!(meta.highest_height, BlockHeight::new(1));
    }

    let _ = std::fs::remove_dir_all(temp_dir);
}

#[test]
fn test_concurrent_rpc_and_consensus_commit_no_deadlock() {
    use rots_rpc::{JsonRpcRequest, RpcContext, RpcDispatcher};
    use rots_staking::{EpochSchedule, StakingPool};
    use rots_utxo::UtxoSet;

    let temp_dir = std::env::temp_dir().join("rots_test_concurrent_deadlock_free");
    let _ = std::fs::remove_dir_all(&temp_dir);

    let db = Database::open(&temp_dir).expect("Fallo al abrir base de datos");
    ClusterGenesis::init_database(&db).expect("Fallo al inicializar bloque Génesis");

    let kp = MlDsa87KeyPair::generate().unwrap();
    let val_info = ValidatorInfo {
        validator_id: hash512(kp.public_key().as_bytes()),
        public_key: kp.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![val_info]).unwrap();

    let db_arc = Arc::new(Mutex::new(db));
    let utxo_arc = Arc::new(Mutex::new(UtxoSet::new()));
    let mempool_arc = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let staking_pool = Arc::new(Mutex::new(StakingPool::new(val_set.clone(), EpochSchedule::default())));

    let bft_engine = BftEngine::new(val_set, kp);
    let worker = Arc::new(Mutex::new(ConsensusWorker::new(
        bft_engine,
        Arc::clone(&db_arc),
        Arc::clone(&utxo_arc),
        Arc::clone(&mempool_arc),
        BlockHeight::new(100_000),
    )));

    let rpc_ctx = RpcContext {
        chain_id: "rots-testnet".into(),
        db: Arc::clone(&db_arc),
        utxo_set: Arc::clone(&utxo_arc),
        mempool: Arc::clone(&mempool_arc),
        staking_pool: Arc::clone(&staking_pool),
        tx_broadcaster: None,
    };

    // Hilo 1: Realiza consultas RPC y envíos continuos compitiendo por locks
    let rpc_handle = {
        let ctx = rpc_ctx.clone();
        std::thread::spawn(move || {
            for i in 0..100 {
                let req_info = JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    method: "rots_getNetworkInfo".into(),
                    params: vec![],
                    id: i,
                };
                let resp = RpcDispatcher::dispatch(req_info, &ctx);
                assert!(resp.error.is_none());

                let req_block = JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    method: "rots_blockNumber".into(),
                    params: vec![],
                    id: i + 1000,
                };
                let resp_b = RpcDispatcher::dispatch(req_block, &ctx);
                assert!(resp_b.error.is_none());
            }
        })
    };

    // Hilo 2: Concurre proponiendo y finalizando bloques en disco
    let worker_handle = {
        let worker_ref = Arc::clone(&worker);
        std::thread::spawn(move || {
            for round in 1..=10 {
                let now = 1_700_000_000 + round;
                let mut w = worker_ref.lock().unwrap();
                if let Ok((block, vote)) = w.propose_and_vote(now) {
                    let _ = w.handle_vote(vote);
                    let _ = block;
                }
            }
        })
    };

    rpc_handle.join().expect("Hilo RPC finalizó sin deadlock");
    worker_handle.join().expect("Hilo Worker finalizó sin deadlock");

    let _ = std::fs::remove_dir_all(temp_dir);
}

#[test]
fn test_node_service_new_fails_on_corrupt_utxo_snapshot() {
    use rots_consensus_types::{ValidatorInfo, ValidatorSet};
    use rots_crypto_hash::hash512;
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_node::service::NodeService;
    use rots_storage::Database;
    use rots_types::BlockHeight;

    let temp_dir = std::env::temp_dir().join("rots_test_node_service_corrupt_utxo");
    let _ = std::fs::remove_dir_all(&temp_dir);
    let db = Database::open(&temp_dir).unwrap();

    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let v0 = ValidatorInfo {
        validator_id: hash512(kp0.public_key().as_bytes()),
        public_key: kp0.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![v0.clone()]).unwrap();

    // 1. En una base de datos limpia sin snapshot previo, NodeService::new arranca correctamente (Ok)
    let s1 = NodeService::new(
        db,
        val_set.clone(),
        kp0,
        BlockHeight::new(100),
    );
    assert!(s1.is_ok(), "Base de datos limpia debe arrancar sin error");

    // 2. Corromper intencionalmente el archivo de instantánea UTXO en disco
    let snapshot_path = temp_dir.join("state").join("utxo_set.snapshot");
    std::fs::create_dir_all(snapshot_path.parent().unwrap()).unwrap();
    std::fs::write(&snapshot_path, b"datos_corruptos_sin_checksum_blake3").unwrap();

    // 3. Abrir la base de datos con el snapshot corrupto
    let db_corrupt = Database::open(&temp_dir).unwrap();
    let kp_retry = MlDsa87KeyPair::generate().unwrap();
    let s2 = NodeService::new(
        db_corrupt,
        val_set,
        kp_retry,
        BlockHeight::new(100),
    );

    // Debe fallar con error descriptivo y NUNCA silenciar el error con unwrap_or_default
    assert!(
        s2.is_err(),
        "NodeService::new debe fallar si la instantánea UTXO está corrupta (MEDIO-1)"
    );
    let err_msg = s2.err().unwrap();
    assert!(
        err_msg.contains("Error crítico al cargar instantánea UTXO"),
        "El mensaje de error debe indicar claramente el fallo crítico: {}",
        err_msg
    );

    let _ = std::fs::remove_dir_all(temp_dir);
}

#[test]
fn test_node_config_customization_and_service_initialization() {
    use rots_node::config::{NodeConfig, DEFAULT_MAX_PEERS, DEFAULT_P2P_PORT, DEFAULT_RPC_PORT};
    use rots_node::service::NodeService;
    use rots_node::cluster::{ClusterNodeConfig, ConfigLoader};

    // 1. Verificación de valores por defecto de NodeConfig
    let default_cfg = NodeConfig::default();
    assert_eq!(default_cfg.p2p_port, DEFAULT_P2P_PORT);
    assert_eq!(default_cfg.rpc_port, DEFAULT_RPC_PORT);
    assert_eq!(default_cfg.max_peers, DEFAULT_MAX_PEERS);
    assert_eq!(default_cfg.p2p_addr(), "0.0.0.0:8333".parse().unwrap());
    assert_eq!(default_cfg.rpc_addr(), "127.0.0.1:8545".parse().unwrap());

    // 2. Personalización de NodeConfig y creación de NodeService
    let temp_dir = std::env::temp_dir().join("rots_test_node_config_init");
    let _ = std::fs::remove_dir_all(&temp_dir);

    let custom_cfg = NodeConfig::new(
        temp_dir.clone(),
        9333,
        9545,
        128,
        BlockHeight::new(500_000),
    );
    assert_eq!(custom_cfg.p2p_port, 9333);
    assert_eq!(custom_cfg.rpc_port, 9545);
    assert_eq!(custom_cfg.max_peers, 128);
    assert_eq!(custom_cfg.p2p_addr(), "0.0.0.0:9333".parse().unwrap());
    assert_eq!(custom_cfg.rpc_addr(), "127.0.0.1:9545".parse().unwrap());

    let kp = MlDsa87KeyPair::generate().unwrap();
    let val_info = ValidatorInfo {
        validator_id: hash512(kp.public_key().as_bytes()),
        public_key: kp.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![val_info]).unwrap();

    let service = NodeService::from_config(&custom_cfg, val_set, kp);
    assert!(service.is_ok(), "NodeService::from_config debe inicializarse correctamente");

    // 3. Verificación de persistencia y análisis de rpc_port y max_peers en ClusterNodeConfig y ConfigLoader
    let config_file = temp_dir.join("test_cluster.conf");
    let mut cluster_cfg = ClusterNodeConfig::default();
    cluster_cfg.max_peers = 75;
    cluster_cfg.rpc_addr = Some("127.0.0.1:8999".parse().unwrap());

    ConfigLoader::save_to_file(&config_file, &cluster_cfg).expect("Guardado de configuración exitoso");

    let loaded_cfg = ConfigLoader::load_from_file(&config_file).expect("Carga de configuración exitosa");
    assert_eq!(loaded_cfg.max_peers, 75);
    assert_eq!(loaded_cfg.rpc_addr, Some("127.0.0.1:8999".parse().unwrap()));

    let _ = std::fs::remove_dir_all(temp_dir);
}

#[test]
fn test_apply_historical_block_catch_up_sync() {
    let temp_dir1 = std::env::temp_dir().join("rots_test_sync_w1");
    let temp_dir2 = std::env::temp_dir().join("rots_test_sync_w2");
    let _ = std::fs::remove_dir_all(&temp_dir1);
    let _ = std::fs::remove_dir_all(&temp_dir2);

    let db1 = Database::open(&temp_dir1).unwrap();
    ClusterGenesis::init_database(&db1).unwrap();

    let db2 = Database::open(&temp_dir2).unwrap();
    ClusterGenesis::init_database(&db2).unwrap();

    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let kp2 = MlDsa87KeyPair::generate().unwrap();
    let val_info = ValidatorInfo {
        validator_id: hash512(kp1.public_key().as_bytes()),
        public_key: kp1.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![val_info]).unwrap();

    let total_emission_blocks = BlockHeight::new(100_000);
    let utxo1 = Arc::new(Mutex::new(db1.load_utxo_snapshot().unwrap()));
    let mempool1 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let bft1 = BftEngine::new_with_storage(val_set.clone(), kp1, db1.base_dir()).unwrap();

    let mut worker1 = ConsensusWorker::new(
        bft1,
        Arc::new(Mutex::new(db1)),
        utxo1,
        mempool1,
        total_emission_blocks,
    );

    // Worker 1 produce el bloque 1
    let (block1, _) = worker1.propose_and_vote(1000).expect("Produce bloque 1");
    assert_eq!(block1.header.height, BlockHeight::new(1));

    // Worker 2 arranca en altura 0 y aplica bloque histórico 1 mediante Catch-Up
    let utxo2 = Arc::new(Mutex::new(db2.load_utxo_snapshot().unwrap()));
    let mempool2 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let bft2 = BftEngine::new_with_storage(val_set, kp2, db2.base_dir()).unwrap();

    let mut worker2 = ConsensusWorker::new(
        bft2,
        Arc::new(Mutex::new(db2)),
        utxo2,
        mempool2,
        total_emission_blocks,
    );
    assert_eq!(worker2.last_committed_height, BlockHeight::new(0));

    // Aplicar bloque histórico
    worker2.apply_historical_block(&block1).expect("Catch-up exitoso de bloque 1");
    assert_eq!(worker2.last_committed_height, BlockHeight::new(1));

    // Intento de aplicar el mismo bloque de nuevo (debe ser idempotente)
    worker2.apply_historical_block(&block1).expect("Idempotente");

    // Intento de aplicar un bloque con salto de altura (ej. #3) debe fallar
    let mut block_invalid = block1.clone();
    block_invalid.header.height = BlockHeight::new(3);
    assert!(worker2.apply_historical_block(&block_invalid).is_err());

    let _ = std::fs::remove_dir_all(temp_dir1);
    let _ = std::fs::remove_dir_all(temp_dir2);
}
