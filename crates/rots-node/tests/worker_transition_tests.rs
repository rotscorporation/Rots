use std::sync::{Arc, Mutex};
use rots_consensus_bft::BftEngine;
use rots_consensus_types::{ValidatorInfo, ValidatorSet, Vote};
use rots_crypto_hash::hash512;
use rots_crypto_pqc::{MlDsa87KeyPair, PqcSignature};
use rots_mempool::{Mempool, MempoolConfig};
use rots_node::cluster::consensus_worker::ConsensusWorker;
use rots_node::cluster::genesis::ClusterGenesis;
use rots_storage::Database;
use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
use rots_monetary::constants::TOTAL_BLOCKS_CANONICAL;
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
    db.save_utxo_snapshot_at_height(&utxo_set, 0).unwrap();

    let db_arc = Arc::new(Mutex::new(db));
    let utxo_arc = Arc::new(Mutex::new(utxo_set));
    let mempool_arc = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let total_emission_blocks = BlockHeight::new(TOTAL_BLOCKS_CANONICAL);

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

    let rpc_ctx = RpcContext::new(
        "rots-testnet".into(),
        Arc::clone(&db_arc),
        Arc::clone(&utxo_arc),
        Arc::clone(&mempool_arc),
        Arc::clone(&staking_pool),
        None,
    );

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
    drop(s1);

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
    let cluster_cfg = ClusterNodeConfig {
        max_peers: 75,
        rpc_addr: Some("127.0.0.1:8999".parse().unwrap()),
        ..Default::default()
    };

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

    // Worker 1 produce el bloque 1 y forma su QC certificador
    let (block1, _vote1) = worker1.propose_and_vote(1000).expect("Produce bloque 1");
    let qc1 = worker1.engine.state.highest_qc.clone();
    assert_eq!(block1.header.height, BlockHeight::new(1));

    // Worker 2 arranca en altura 0 y aplica bloque histórico 1 mediante Catch-Up certificado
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

    // Aplicar bloque histórico certificado
    worker2
        .apply_historical_block_certified(&block1, &qc1)
        .expect("Catch-up exitoso de bloque 1");
    assert_eq!(worker2.last_committed_height, BlockHeight::new(1));

    // Intento de aplicar el mismo bloque de nuevo (debe ser idempotente)
    worker2
        .apply_historical_block_certified(&block1, &qc1)
        .expect("Idempotente");

    // Intento de aplicar un bloque con salto de altura (ej. #3) debe fallar
    let mut block_invalid = block1.clone();
    block_invalid.header.height = BlockHeight::new(3);
    assert!(worker2.apply_historical_block_certified(&block_invalid, &qc1).is_err());

    let _ = std::fs::remove_dir_all(temp_dir1);
    let _ = std::fs::remove_dir_all(temp_dir2);
}

#[test]
fn test_sec_bft_02_equivocation_slashes_validator_in_worker() {
    let temp_dir = std::env::temp_dir().join("rots_test_equivocation_slash");
    let _ = std::fs::remove_dir_all(&temp_dir);

    let db = Database::open(&temp_dir).unwrap();
    ClusterGenesis::init_database(&db).unwrap();

    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let kp1 = MlDsa87KeyPair::generate().unwrap();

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

    let val_set = ValidatorSet::new(vec![v0.clone(), v1.clone()]).unwrap();
    let schedule = rots_staking::EpochSchedule::new(100);
    let mut pool = rots_staking::StakingPool::new(val_set.clone(), schedule);

    // v1 ya está registrado por StakingPool::new con MINIMUM_VALIDATOR_STAKE; añadimos más stake
    pool.add_stake(&v1.validator_id, rots_staking::MINIMUM_VALIDATOR_STAKE).unwrap();
    let stake_amount = rots_staking::MINIMUM_VALIDATOR_STAKE.checked_mul(2).unwrap();
    let staking_pool = Arc::new(Mutex::new(pool));

    let bft = BftEngine::new(val_set.clone(), kp0);
    let utxo = Arc::new(Mutex::new(db.load_utxo_snapshot().unwrap()));
    let mempool = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));

    let mut worker = ConsensusWorker::new(
        bft,
        Arc::new(Mutex::new(db)),
        utxo,
        mempool,
        BlockHeight::new(100_000),
    );
    worker.set_staking_pool(Arc::clone(&staking_pool));

    // Voto 1 de v1 para bloque A en vista 1
    let hash_a = hash512(b"block_proposal_alpha");
    let digest_a = Vote::compute_digest(&hash_a, rots_consensus_types::ViewNumber::new(1), BlockHeight::new(1));
    let sig_a = kp1.sign(digest_a.as_bytes()).unwrap();
    let vote1 = Vote {
        block_hash: hash_a,
        view: rots_consensus_types::ViewNumber::new(1),
        height: BlockHeight::new(1),
        voter: v1.validator_id,
        signature: sig_a.to_bytes(),
    };

    assert!(worker.handle_vote(vote1).is_ok());

    // Voto 2 de v1 para bloque B en vista 1 (equivocación)
    let hash_b = hash512(b"block_proposal_beta");
    let digest_b = Vote::compute_digest(&hash_b, rots_consensus_types::ViewNumber::new(1), BlockHeight::new(1));
    let sig_b = kp1.sign(digest_b.as_bytes()).unwrap();
    let vote2 = Vote {
        block_hash: hash_b,
        view: rots_consensus_types::ViewNumber::new(1),
        height: BlockHeight::new(1),
        voter: v1.validator_id,
        signature: sig_b.to_bytes(),
    };

    // El segundo voto debe fallar y ENCOLAR la evidencia para slashing on-chain sin mutar localmente (cierra C-BFT-02)
    let res = worker.handle_vote(vote2);
    assert!(res.is_err());

    {
        let pool_locked = staking_pool.lock().unwrap();
        assert_eq!(
            pool_locked.total_slashed(),
            Amount::ZERO,
            "C-BFT-02: handle_vote no debe mutar StakingPool localmente antes de consenso on-chain"
        );
    }

    // Avanzar al turno del líder v0 (vista 2) para que proponga un bloque incluyendo la evidencia on-chain
    worker.engine.pacemaker.advance_to(rots_consensus_types::ViewNumber::new(2));
    let (slash_block, vote_v0) = worker.propose_and_vote(1_700_000_010).unwrap();
    assert_eq!(
        slash_block.equivocations.len(),
        1,
        "El bloque propuesto debe incluir la evidencia de equivocación on-chain"
    );
    // Firmar QC de 2/2 para consolidar el bloque on-chain y verificar que el slashing se aplica deterministamente
    let digest_s = Vote::compute_digest(
        &slash_block.block_hash(),
        slash_block.header.view,
        slash_block.header.height,
    );
    let sig_v1 = kp1.sign(digest_s.as_bytes()).unwrap();
    let qc_slash = rots_consensus_types::QuorumCertificate {
        block_hash: slash_block.block_hash(),
        view: slash_block.header.view,
        height: slash_block.header.height,
        signatures: vec![
            (vote_v0.voter, vote_v0.signature.clone()),
            (v1.validator_id, sig_v1.as_bytes().to_vec()),
        ],
    };
    worker
        .apply_historical_block_certified(&slash_block, &qc_slash)
        .expect("El bloque con equivocación on-chain debe aplicarse y ejecutar slashing");

    let mut pool_locked = staking_pool.lock().unwrap();
    // Total confiscado debe ser igual al stake total de v1 (fundacional + adicional)
    assert_eq!(pool_locked.total_slashed(), stake_amount);
    // Candidato retirado de candidatos activos
    assert!(pool_locked.remove_candidate(&v1.validator_id).is_err());

    let _ = std::fs::remove_dir_all(temp_dir);
}

#[test]
fn test_sec_node_03_historical_block_validations() {
    let temp_dir1 = std::env::temp_dir().join("rots_test_sec_node_03_w1");
    let temp_dir2 = std::env::temp_dir().join("rots_test_sec_node_03_w2");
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

    let total_emission = BlockHeight::new(100_000);
    let utxo1 = Arc::new(Mutex::new(db1.load_utxo_snapshot().unwrap()));
    let mempool1 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let bft1 = BftEngine::new_with_storage(val_set.clone(), kp1, db1.base_dir()).unwrap();

    let mut worker1 = ConsensusWorker::new(bft1, Arc::new(Mutex::new(db1)), utxo1, mempool1, total_emission);
    let (block1, _vote1) = worker1.propose_and_vote(1000).unwrap();
    let qc1 = worker1.engine.state.highest_qc.clone();

    let utxo2 = Arc::new(Mutex::new(db2.load_utxo_snapshot().unwrap()));
    let mempool2 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let bft2 = BftEngine::new_with_storage(val_set, kp2, db2.base_dir()).unwrap();
    let mut worker2 = ConsensusWorker::new(bft2, Arc::new(Mutex::new(db2)), utxo2, mempool2, total_emission);

    // 1. Bloque con parent_hash corrupto debe ser rechazado (incluso si estuviera firmado)
    let mut corrupt_parent = block1.clone();
    corrupt_parent.header.parent_hash = hash512(b"wrong_parent_hash");
    let err1 = worker2.apply_historical_block_certified(&corrupt_parent, &qc1);
    assert!(err1.is_err());

    // 2. Bloque con state_root corrupto debe ser rechazado
    let mut corrupt_root = block1.clone();
    corrupt_root.header.state_root = hash512(b"wrong_state_root");
    let err2 = worker2.apply_historical_block_certified(&corrupt_root, &qc1);
    assert!(err2.is_err());

    let _ = std::fs::remove_dir_all(temp_dir1);
    let _ = std::fs::remove_dir_all(temp_dir2);
}

#[test]
fn test_audit_worker_rejects_forged_gossip_qc_and_forged_genesis_qc_at_height_2() {
    use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber};
    use rots_crypto_hash::MerkleTree512;

    let temp_dir = std::env::temp_dir().join("rots_test_audit_forged_qc_worker");
    let _ = std::fs::remove_dir_all(&temp_dir);

    let db = Database::open(&temp_dir).unwrap();
    ClusterGenesis::init_database(&db).unwrap();

    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let kp1 = MlDsa87KeyPair::generate().unwrap();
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
    let val_set = ValidatorSet::new(vec![v0.clone(), v1.clone()]).unwrap();

    let utxo = Arc::new(Mutex::new(db.load_utxo_snapshot().unwrap()));
    let mempool = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let bft = BftEngine::new_with_storage(val_set.clone(), kp0.clone(), db.base_dir()).unwrap();
    let mut worker = ConsensusWorker::new(
        bft,
        Arc::new(Mutex::new(db)),
        utxo,
        mempool,
        BlockHeight::new(TOTAL_BLOCKS_CANONICAL),
    );

    // 1. QC falsificado vía gossip debe ser rechazado sin mutar highest_qc ni pacemaker
    let forged_qc = QuorumCertificate {
        block_hash: hash512(b"fake_block_halt"),
        view: ViewNumber::new(999_999),
        height: BlockHeight::new(999_999),
        signatures: vec![(v0.validator_id, vec![0xaa; 64]), (v1.validator_id, vec![0xbb; 64])],
    };
    assert!(worker.handle_qc(&forged_qc).is_err());
    assert_eq!(worker.engine.state.highest_qc.view, ViewNumber::GENESIS);
    assert_eq!(worker.engine.pacemaker.current_view(), ViewNumber::new(1));

    // 2. Aplicar bloque #1 válido (height=1 puede usar genesis QC) y luego intentar aplicar bloque #2 con genesis QC falsificado
    let mut sim_utxo = worker.utxo_set.lock().unwrap().clone();
    let cb1 = Transaction::new_coinbase(
        1,
        TxInput::new_coinbase(b"cb1"),
        vec![TxOutput::new(Amount::from_allianz(100), v0.validator_id)],
        BlockHeight::new(1),
    )
    .unwrap();
    rots_utxo::BlockApplicator::apply_block(&mut sim_utxo, &cb1, &[], BlockHeight::new(1), BlockHeight::new(TOTAL_BLOCKS_CANONICAL)).unwrap();
    let mut header1 = BlockHeader {
        parent_hash: rots_crypto_hash::Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: MerkleTree512::from_leaves(&[cb1.tx_id()]).unwrap().root(),
        state_root: sim_utxo.state_root(),
        timestamp: 1_700_000_001,
        proposer: v1.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let h1_digest = header1.proposal_sign_digest();
    header1.proposer_signature = kp1.sign(h1_digest.as_bytes()).unwrap().as_bytes().to_vec();
    let b1 = Block::new(header1, vec![cb1]).unwrap();
    let d1 = Vote::compute_digest(&b1.block_hash(), b1.header.view, b1.header.height);
    let qc1 = QuorumCertificate {
        block_hash: b1.block_hash(),
        view: b1.header.view,
        height: b1.header.height,
        signatures: vec![
            (v0.validator_id, kp0.sign(d1.as_bytes()).unwrap().as_bytes().to_vec()),
            (v1.validator_id, kp1.sign(d1.as_bytes()).unwrap().as_bytes().to_vec()),
        ],
    };
    worker.apply_historical_block_certified(&b1, &qc1).expect("Bloque 1 válido");

    // Bloque 2 con QuorumCertificate::genesis() DEBE ser rechazado
    let cb2 = Transaction::new_coinbase(
        1,
        TxInput::new_coinbase(b"cb2"),
        vec![TxOutput::new(Amount::from_allianz(100), v0.validator_id)],
        BlockHeight::new(2),
    )
    .unwrap();
    rots_utxo::BlockApplicator::apply_block(&mut sim_utxo, &cb2, &[], BlockHeight::new(2), BlockHeight::new(TOTAL_BLOCKS_CANONICAL)).unwrap();
    let mut header2 = BlockHeader {
        parent_hash: b1.block_hash(),
        height: BlockHeight::new(2),
        view: ViewNumber::new(2),
        tx_merkle_root: MerkleTree512::from_leaves(&[cb2.tx_id()]).unwrap().root(),
        state_root: sim_utxo.state_root(),
        timestamp: 1_700_000_002,
        proposer: v0.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let h2_digest = header2.proposal_sign_digest();
    header2.proposer_signature = kp0.sign(h2_digest.as_bytes()).unwrap().as_bytes().to_vec();
    let b2_forged = Block::new(header2, vec![cb2]).unwrap();
    let d2 = Vote::compute_digest(&b2_forged.block_hash(), b2_forged.header.view, b2_forged.header.height);
    let qc2 = QuorumCertificate {
        block_hash: b2_forged.block_hash(),
        view: b2_forged.header.view,
        height: b2_forged.header.height,
        signatures: vec![
            (v0.validator_id, kp0.sign(d2.as_bytes()).unwrap().as_bytes().to_vec()),
            (v1.validator_id, kp1.sign(d2.as_bytes()).unwrap().as_bytes().to_vec()),
        ],
    };
    let err = worker.apply_historical_block_certified(&b2_forged, &qc2);
    assert!(err.is_err(), "Bloque #2 con genesis QC debe ser rechazado");

    // 3. handle_proposal_observer debe rechazar propuesta con proponente o QC inválido
    assert!(worker.handle_proposal_observer(&b2_forged).is_err());

    let _ = std::fs::remove_dir_all(temp_dir);
}

#[test]
fn test_bloque1_shard_equivocation_proposal_and_control_state_persistence() {
    use rots_consensus_types::{ShardControlState, ShardId, ShardPhase, ViewNumber, Vote};
    use rots_staking::{EpochSchedule, StakingPool};
    use rots_utxo::UtxoSet;

    let temp_dir = std::env::temp_dir().join(format!(
        "rots_bloque1_shard_eq_persist_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let db = Database::open(&temp_dir).unwrap();

    // 1. Verificar persistencia atómica de ShardControlState en Database (CRIT-02)
    let mut ctrl = ShardControlState::new(4);
    ctrl.phase = ShardPhase::Sharded;
    ctrl.active_shards = 4;
    ctrl.target_shards = 4;
    ctrl.ema_occupancy_bps = 8_500;
    ctrl.split_started_height = None;
    db.save_shard_control_state(&ctrl).unwrap();
    let loaded = db
        .load_shard_control_state()
        .unwrap()
        .expect("Debe recuperar ShardControlState persistido");
    assert_eq!(loaded, ctrl);

    // 2. Verificar que `propose_and_vote` incluye `pending_shard_equivocations` y ejecuta slashing (CRIT-03)
    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let v0 = ValidatorInfo::from_public_key(kp0.public_key().as_bytes().to_vec(), 100);
    let v1 = ValidatorInfo::from_public_key(kp1.public_key().as_bytes().to_vec(), 100);
    let val_set = ValidatorSet::new(vec![v0.clone(), v1.clone()]).unwrap();
    let staking_pool = Arc::new(Mutex::new(StakingPool::new(
        val_set.clone(),
        EpochSchedule::default(),
    )));

    let db_arc = Arc::new(Mutex::new(db));
    let utxo_arc = Arc::new(Mutex::new(UtxoSet::new()));
    let mempool_arc = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));

    let mut engine = BftEngine::new(val_set.clone(), kp0.clone());
    // Seleccionar vista donde kp0 es líder
    let leader_view = if val_set.select_leader(ViewNumber::new(1)).validator_id == v0.validator_id {
        ViewNumber::new(1)
    } else {
        ViewNumber::new(2)
    };
    engine.pacemaker.advance_to(leader_view);

    let mut worker = ConsensusWorker::new(
        engine,
        Arc::clone(&db_arc),
        Arc::clone(&utxo_arc),
        Arc::clone(&mempool_arc),
        BlockHeight::new(TOTAL_BLOCKS_CANONICAL),
    );
    worker.set_staking_pool(Arc::clone(&staking_pool));

    // Construir doble firma real de v1 sobre ShardId(1)
    let sid1 = ShardId::new(1);
    let bh_a = hash512(b"shard1_block_a");
    let bh_b = hash512(b"shard1_block_b");
    let d_a = Vote::compute_digest_for_shard(&bh_a, ViewNumber::new(5), BlockHeight::new(3), sid1);
    let d_b = Vote::compute_digest_for_shard(&bh_b, ViewNumber::new(5), BlockHeight::new(3), sid1);
    let vote_a = Vote {
        block_hash: bh_a,
        view: ViewNumber::new(5),
        height: BlockHeight::new(3),
        voter: v1.validator_id,
        signature: kp1.sign(d_a.as_bytes()).unwrap().as_bytes().to_vec(),
    };
    let vote_b = Vote {
        block_hash: bh_b,
        view: ViewNumber::new(5),
        height: BlockHeight::new(3),
        voter: v1.validator_id,
        signature: kp1.sign(d_b.as_bytes()).unwrap().as_bytes().to_vec(),
    };
    worker
        .pending_shard_equivocations
        .push((sid1, vote_a, vote_b));

    let (proposed_block, _vote) = worker
        .propose_and_vote(1_700_000_010)
        .expect("propose_and_vote debe incluir shard_equivocations válidas");
    assert_eq!(
        proposed_block.shard_equivocations.len(),
        1,
        "El bloque propuesto en Shard 0 debe incluir la evidencia multi-shard"
    );
    assert!(
        proposed_block.verify_merkle_root(),
        "tx_merkle_root debe comprometer la evidencia shard_equivocations"
    );

    let _ = std::fs::remove_dir_all(temp_dir);
}
