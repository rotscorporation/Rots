//! Test de integración multi-nodo: dos nodos independientes, dos billeteras post-cuánticas
//! y ciclo completo de 2 transacciones (ida Alice -> Bob, y vuelta Bob -> Alice).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rots_consensus_bft::BftEngine;
use rots_consensus_types::{ValidatorInfo, ValidatorSet};
use rots_crypto_hash::hash512;
use rots_crypto_pqc::{MlDsa87KeyPair, PqcScheme};
use rots_mempool::{Mempool, MempoolConfig};
use rots_node::cli::tx_builder::WalletTxBuilder;
use rots_node::cli::SimpleRpcClient;
use rots_node::cluster::consensus_worker::ConsensusWorker;
use rots_node::cluster::genesis::ClusterGenesis;
use rots_node::cluster::hex::hex_encode;
use rots_rpc::{RpcContext, RpcServer};
use rots_storage::{Database, PruningPolicy, StorageCodec};
use rots_tx::{OutPoint, TxOutput};
use rots_monetary::constants::TOTAL_BLOCKS_CANONICAL;
use rots_types::{Amount, BlockHeight};
use rots_utxo::{AccountLedgerState, UtxoEntry};
use rots_wallet::UnlockedWallet;

#[test]
fn test_two_nodes_and_wallets_bidirectional_transactions() {
    let handler = std::thread::Builder::new()
        .name("two-nodes-test".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(16 * 1024 * 1024)
                .build()
                .unwrap();
            rt.block_on(run_two_nodes_and_wallets_bidirectional_transactions());
        })
        .unwrap();
    handler.join().unwrap();
}

async fn run_two_nodes_and_wallets_bidirectional_transactions() {
    let base_temp = std::env::temp_dir().join(format!("rots_test_2nodes_{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()));
    let dir_node_a = base_temp.join("node_a");
    let dir_node_b = base_temp.join("node_b");

    let _ = std::fs::remove_dir_all(&base_temp);
    std::fs::create_dir_all(&dir_node_a).unwrap();
    std::fs::create_dir_all(&dir_node_b).unwrap();

    // 1. Inicialización de bases de datos para Nodo A y Nodo B
    let db_a = Database::open(&dir_node_a).expect("Fallo al abrir DB Nodo A");
    let genesis_hash_a = ClusterGenesis::init_database(&db_a).expect("Génesis Nodo A");

    let db_b = Database::open(&dir_node_b).expect("Fallo al abrir DB Nodo B");
    let genesis_hash_b = ClusterGenesis::init_database(&db_b).expect("Génesis Nodo B");

    assert_eq!(genesis_hash_a, genesis_hash_b, "Los bloques Génesis deben ser idénticos");

    // 2. Creación de dos billeteras post-cuánticas (Alice y Bob) con ML-DSA-87
    let kp_alice = MlDsa87KeyPair::generate().unwrap();
    let addr_alice = hash512(kp_alice.public_key().as_bytes());
    let wallet_alice = UnlockedWallet::new(
        PqcScheme::MlDsa87,
        addr_alice,
        kp_alice.public_key().as_bytes().to_vec(),
        kp_alice.secret_key().as_bytes().to_vec(),
    );

    let kp_bob = MlDsa87KeyPair::generate().unwrap();
    let addr_bob = hash512(kp_bob.public_key().as_bytes());
    let wallet_bob = UnlockedWallet::new(
        PqcScheme::MlDsa87,
        addr_bob,
        kp_bob.public_key().as_bytes().to_vec(),
        kp_bob.secret_key().as_bytes().to_vec(),
    );

    // 3. Fondeo inicial de Alice con 100 ROTS en ambas bases de datos
    let initial_tx_id = hash512(b"genesis_funding_tx_alice_100_rots");
    let alice_funding_outpoint = OutPoint::new(initial_tx_id, 0);
    let funding_amount = Amount::from_tokens(100).unwrap();
    let funding_entry = UtxoEntry::new_regular(
        TxOutput::new(funding_amount, addr_alice),
        BlockHeight::GENESIS,
    );

    // Guardar UTXO inicial en Nodo A
    let mut utxo_a = db_a.load_utxo_snapshot().unwrap();
    utxo_a.insert(alice_funding_outpoint, funding_entry.clone());
    db_a.save_utxo_snapshot(&utxo_a).unwrap();

    let mut acc_state_a = AccountLedgerState::new();
    acc_state_a.consolidate_from_utxo_set(&utxo_a, BlockHeight::GENESIS);
    db_a.save_account_snapshot(acc_state_a.accounts()).unwrap();

    // Guardar UTXO inicial en Nodo B (estado compartido inicial)
    let mut utxo_b = db_b.load_utxo_snapshot().unwrap();
    utxo_b.insert(alice_funding_outpoint, funding_entry);
    db_b.save_utxo_snapshot(&utxo_b).unwrap();

    let mut acc_state_b = AccountLedgerState::new();
    acc_state_b.consolidate_from_utxo_set(&utxo_b, BlockHeight::GENESIS);
    db_b.save_account_snapshot(acc_state_b.accounts()).unwrap();

    // 4. Configurar consenso BFT compartido
    let val_kp = MlDsa87KeyPair::generate().unwrap();
    let val_info = ValidatorInfo {
        validator_id: hash512(val_kp.public_key().as_bytes()),
        public_key: val_kp.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![val_info]).unwrap();

    let total_emission_blocks = BlockHeight::new(TOTAL_BLOCKS_CANONICAL);
    let db_a_arc = Arc::new(Mutex::new(db_a));
    let utxo_a_arc = Arc::new(Mutex::new(utxo_a));
    let mempool_a_arc = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let acc_state_a_arc = Arc::new(Mutex::new(acc_state_a));

    let bft_a = BftEngine::new_with_storage(val_set.clone(), val_kp.clone(), dir_node_a.clone()).unwrap();
    let mut worker_a = ConsensusWorker::new(
        bft_a,
        Arc::clone(&db_a_arc),
        Arc::clone(&utxo_a_arc),
        Arc::clone(&mempool_a_arc),
        total_emission_blocks,
    );
    worker_a.set_account_state(Arc::clone(&acc_state_a_arc));
    worker_a.set_pruning_policy(PruningPolicy::new_31_days());
    let worker_a_arc = Arc::new(Mutex::new(worker_a));

    let db_b_arc = Arc::new(Mutex::new(db_b));
    let utxo_b_arc = Arc::new(Mutex::new(utxo_b));
    let mempool_b_arc = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let acc_state_b_arc = Arc::new(Mutex::new(acc_state_b));

    let bft_b = BftEngine::new_with_storage(val_set.clone(), val_kp, dir_node_b.clone()).unwrap();
    let mut worker_b = ConsensusWorker::new(
        bft_b,
        Arc::clone(&db_b_arc),
        Arc::clone(&utxo_b_arc),
        Arc::clone(&mempool_b_arc),
        total_emission_blocks,
    );
    worker_b.set_account_state(Arc::clone(&acc_state_b_arc));
    worker_b.set_pruning_policy(PruningPolicy::new_31_days());
    let worker_b_arc = Arc::new(Mutex::new(worker_b));

    // 5. Iniciar Servidores JSON-RPC en puertos dedicados para Nodo A y Nodo B
    let rpc_port_a = 18545;
    let rpc_port_b = 18546;
    let rpc_addr_a: std::net::SocketAddr = format!("127.0.0.1:{}", rpc_port_a).parse().unwrap();
    let rpc_addr_b: std::net::SocketAddr = format!("127.0.0.1:{}", rpc_port_b).parse().unwrap();

    let staking_a = Arc::new(Mutex::new(rots_staking::StakingPool::new(val_set.clone(), rots_staking::EpochSchedule::default())));
    let staking_b = Arc::new(Mutex::new(rots_staking::StakingPool::new(val_set.clone(), rots_staking::EpochSchedule::default())));

    let rpc_ctx_a = RpcContext {
        chain_id: "rots-testnet-node-a".into(),
        db: Arc::clone(&db_a_arc),
        utxo_set: Arc::clone(&utxo_a_arc),
        mempool: Arc::clone(&mempool_a_arc),
        staking_pool: staking_a,
        tx_broadcaster: None,
        account_state: Some(Arc::clone(&acc_state_a_arc)),
        pruning_policy: Some(PruningPolicy::new_31_days()),
        nullifier_set: None,
    };

    let rpc_ctx_b = RpcContext {
        chain_id: "rots-testnet-node-b".into(),
        db: Arc::clone(&db_b_arc),
        utxo_set: Arc::clone(&utxo_b_arc),
        mempool: Arc::clone(&mempool_b_arc),
        staking_pool: staking_b,
        tx_broadcaster: None,
        account_state: Some(Arc::clone(&acc_state_b_arc)),
        pruning_policy: Some(PruningPolicy::new_31_days()),
        nullifier_set: None,
    };

    let is_running = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let server_a = RpcServer::new(rpc_addr_a, rpc_ctx_a);
    let run_a = Arc::clone(&is_running);
    tokio::spawn(async move {
        let _ = server_a.run(run_a).await;
    });

    let server_b = RpcServer::new(rpc_addr_b, rpc_ctx_b);
    let run_b = Arc::clone(&is_running);
    tokio::spawn(async move {
        let _ = server_b.run(run_b).await;
    });

    // Esperar a que los sockets TCP de RPC estén vinculados
    tokio::time::sleep(Duration::from_millis(200)).await;

    let rpc_url_a = format!("127.0.0.1:{}", rpc_port_a);
    let rpc_url_b = format!("127.0.0.1:{}", rpc_port_b);

    // 6. Verificar saldos iniciales vía HTTP RPC
    let alice_addr_hex = addr_alice.to_string();
    let bob_addr_hex = addr_bob.to_string();

    let bal_a_alice = SimpleRpcClient::call_rpc(&rpc_url_a, "rots_getBalance", &format!("[\"{}\"]", alice_addr_hex)).await.unwrap();
    assert!(bal_a_alice.contains("100"), "Alice debe tener 100 ROTS en Nodo A: {}", bal_a_alice);

    let bal_b_bob = SimpleRpcClient::call_rpc(&rpc_url_b, "rots_getBalance", &format!("[\"{}\"]", bob_addr_hex)).await.unwrap();
    assert!(bal_b_bob.contains("\"atomic\":0"), "Bob debe tener 0 ROTS en Nodo B: {}", bal_b_bob);

    // =========================================================================
    // TRANSACCIÓN 1 (Ida): Alice envía 30 ROTS a Bob conectándose al NODO A
    // =========================================================================
    // 1. Alice consulta sus UTXOs disponibles en Nodo A
    let utxos_resp = SimpleRpcClient::call_rpc(&rpc_url_a, "rots_getUtxos", &format!("[\"{}\"]", alice_addr_hex)).await.unwrap();
    assert!(utxos_resp.contains(&initial_tx_id.to_string()));

    // 2. Alice construye y firma criptográficamente la transacción
    let fee = Amount::from_tokens(1).unwrap();
    let send_amount_1 = Amount::from_tokens(30).unwrap();
    let available_utxos_1 = vec![(alice_funding_outpoint, funding_amount)];

    let tx_1 = WalletTxBuilder::build_and_sign(
        &wallet_alice,
        &available_utxos_1,
        addr_bob,
        send_amount_1,
        fee,
    )
    .expect("Fallo al construir Transacción 1");

    let tx_1_id = tx_1.tx_id();
    let tx_1_bytes = StorageCodec::encode_transaction(&tx_1);
    let tx_1_hex = hex_encode(&tx_1_bytes);

    // 3. Alice transmite la transacción al NODO A vía JSON-RPC
    let send_res_1 = SimpleRpcClient::call_rpc(
        &rpc_url_a,
        "rots_sendRawTransaction",
        &format!("[\"{}\"]", tx_1_hex),
    )
    .await
    .unwrap();
    assert!(send_res_1.contains(&tx_1_id.to_string()), "Tx 1 debe ser aceptada en Mempool Nodo A: {}", send_res_1);

    // 4. Consenso BFT propone Bloque 1 (contiene Tx 1) y Bloque 2 (sella y compromete Bloque 1 vía 2-Chain HotStuff)
    let (block_1, _vote_1) = {
        let mut w_a = worker_a_arc.lock().unwrap();
        w_a.propose_and_vote(1792533700).expect("Nodo A produce Bloque 1")
    };
    assert_eq!(block_1.header.height, BlockHeight::new(1));
    assert_eq!(block_1.transactions.len(), 2); // Coinbase + Tx 1

    let qc_1 = {
        let w_a = worker_a_arc.lock().unwrap();
        w_a.engine.state.highest_qc.clone()
    };

    // Bloque 2 extiende a Bloque 1 para consolidar finalidad (2-chain commit)
    let (block_2, _vote_2) = {
        let mut w_a = worker_a_arc.lock().unwrap();
        w_a.propose_and_vote(1792533710).expect("Nodo A produce Bloque 2 para finalizar Bloque 1")
    };
    let qc_2 = {
        let w_a = worker_a_arc.lock().unwrap();
        w_a.engine.state.highest_qc.clone()
    };

    // 5. Los Bloques 1 y 2 son propagados al NODO B (Catch-Up / Sincronización certificada por QC)
    {
        let mut w_b = worker_b_arc.lock().unwrap();
        w_b.apply_historical_block_certified(&block_1, &qc_1).expect("Nodo B sincroniza y valida Bloque 1");
        w_b.apply_historical_block_certified(&block_2, &qc_2).expect("Nodo B sincroniza y valida Bloque 2");
    }

    // 6. Verificamos saldos vía HTTP RPC tras la Transacción 1:
    // En Nodo A:
    let bal_a_alice_post1 = SimpleRpcClient::call_rpc(&rpc_url_a, "rots_getBalance", &format!("[\"{}\"]", alice_addr_hex)).await.unwrap();
    assert!(bal_a_alice_post1.contains("69"), "Alice debe tener 69 ROTS (100 - 30 - 1) en Nodo A: {}", bal_a_alice_post1);

    let bal_a_bob_post1 = SimpleRpcClient::call_rpc(&rpc_url_a, "rots_getBalance", &format!("[\"{}\"]", bob_addr_hex)).await.unwrap();
    assert!(bal_a_bob_post1.contains("30"), "Bob debe tener 30 ROTS en Nodo A: {}", bal_a_bob_post1);

    // En Nodo B:
    let bal_b_bob_post1 = SimpleRpcClient::call_rpc(&rpc_url_b, "rots_getBalance", &format!("[\"{}\"]", bob_addr_hex)).await.unwrap();
    assert!(bal_b_bob_post1.contains("30"), "Bob debe tener 30 ROTS en Nodo B: {}", bal_b_bob_post1);

    let bal_b_alice_post1 = SimpleRpcClient::call_rpc(&rpc_url_b, "rots_getBalance", &format!("[\"{}\"]", alice_addr_hex)).await.unwrap();
    assert!(bal_b_alice_post1.contains("69"), "Alice debe tener 69 ROTS en Nodo B: {}", bal_b_alice_post1);

    // =========================================================================
    // TRANSACCIÓN 2 (Vuelta): Bob envía 10 ROTS de regreso a Alice conectándose al NODO B
    // =========================================================================
    // 1. Bob consulta sus UTXOs en el NODO B
    let bob_utxos_resp = SimpleRpcClient::call_rpc(&rpc_url_b, "rots_getUtxos", &format!("[\"{}\"]", bob_addr_hex)).await.unwrap();
    assert!(bob_utxos_resp.contains(&tx_1_id.to_string()), "Bob debe tener el UTXO de la Tx 1 en Nodo B");

    // El UTXO recibido por Bob es la salida 0 de Tx 1
    let bob_outpoint = OutPoint::new(tx_1_id, 0);
    let available_utxos_2 = vec![(bob_outpoint, send_amount_1)]; // 30 ROTS

    // 2. Bob construye y firma la transacción de regreso (10 ROTS para Alice, 19 ROTS vuelto, 1 ROTS fee)
    let send_amount_2 = Amount::from_tokens(10).unwrap();
    let tx_2 = WalletTxBuilder::build_and_sign(
        &wallet_bob,
        &available_utxos_2,
        addr_alice,
        send_amount_2,
        fee,
    )
    .expect("Fallo al construir Transacción 2");

    let tx_2_id = tx_2.tx_id();
    let tx_2_bytes = StorageCodec::encode_transaction(&tx_2);
    let tx_2_hex = hex_encode(&tx_2_bytes);

    // 3. Bob transmite la transacción al NODO B vía JSON-RPC
    let send_res_2 = SimpleRpcClient::call_rpc(
        &rpc_url_b,
        "rots_sendRawTransaction",
        &format!("[\"{}\"]", tx_2_hex),
    )
    .await
    .unwrap();
    assert!(send_res_2.contains(&tx_2_id.to_string()), "Tx 2 debe ser aceptada en Mempool Nodo B: {}", send_res_2);

    // 4. La transacción es propagada o incluida en el Bloque 3
    {
        // Propagación de mempool de Nodo B hacia Nodo A
        let mut mem_a = mempool_a_arc.lock().unwrap();
        let utxo_a_lock = utxo_a_arc.lock().unwrap();
        mem_a.insert(tx_2.clone(), &utxo_a_lock, BlockHeight::new(2), 1792533720).unwrap();
    }

    let (block_3, _vote_3) = {
        let mut w_a = worker_a_arc.lock().unwrap();
        w_a.propose_and_vote(1792533730).expect("Nodo A produce Bloque 3 con Tx 2")
    };
    assert_eq!(block_3.header.height, BlockHeight::new(3));
    assert_eq!(block_3.transactions.len(), 2); // Coinbase + Tx 2

    let qc_3 = {
        let w_a = worker_a_arc.lock().unwrap();
        w_a.engine.state.highest_qc.clone()
    };

    // Bloque 4 extiende a Bloque 3 para consolidar finalidad (2-chain commit)
    let (block_4, _vote_4) = {
        let mut w_a = worker_a_arc.lock().unwrap();
        w_a.propose_and_vote(1792533740).expect("Nodo A produce Bloque 4 para finalizar Bloque 3")
    };
    let qc_4 = {
        let w_a = worker_a_arc.lock().unwrap();
        w_a.engine.state.highest_qc.clone()
    };

    // 5. Los Bloques 3 y 4 son propagados y aplicados al NODO B con certificación QC
    {
        let mut w_b = worker_b_arc.lock().unwrap();
        w_b.apply_historical_block_certified(&block_3, &qc_3).expect("Nodo B sincroniza y valida Bloque 3");
        w_b.apply_historical_block_certified(&block_4, &qc_4).expect("Nodo B sincroniza y valida Bloque 4");
    }

    // 6. Verificamos saldos finales vía HTTP RPC en AMBOS nodos:
    // Saldo esperado Alice: 69 ROTS + 10 ROTS recibidos = 79 ROTS
    // Saldo esperado Bob:   30 ROTS - 10 ROTS enviados - 1 ROTS fee = 19 ROTS

    // Verificación en NODO A:
    let bal_a_alice_final = SimpleRpcClient::call_rpc(&rpc_url_a, "rots_getBalance", &format!("[\"{}\"]", alice_addr_hex)).await.unwrap();
    assert!(bal_a_alice_final.contains("79"), "Alice debe tener 79 ROTS en Nodo A: {}", bal_a_alice_final);

    let bal_a_bob_final = SimpleRpcClient::call_rpc(&rpc_url_a, "rots_getBalance", &format!("[\"{}\"]", bob_addr_hex)).await.unwrap();
    assert!(bal_a_bob_final.contains("19"), "Bob debe tener 19 ROTS en Nodo A: {}", bal_a_bob_final);

    // Verificación en NODO B:
    let bal_b_alice_final = SimpleRpcClient::call_rpc(&rpc_url_b, "rots_getBalance", &format!("[\"{}\"]", alice_addr_hex)).await.unwrap();
    assert!(bal_b_alice_final.contains("79"), "Alice debe tener 79 ROTS en Nodo B: {}", bal_b_alice_final);

    let bal_b_bob_final = SimpleRpcClient::call_rpc(&rpc_url_b, "rots_getBalance", &format!("[\"{}\"]", bob_addr_hex)).await.unwrap();
    assert!(bal_b_bob_final.contains("19"), "Bob debe tener 19 ROTS en Nodo B: {}", bal_b_bob_final);

    // 7. Verificación del Saldo Consolidado en O(1) (rots_getAccountBalance)
    let acc_a_alice = SimpleRpcClient::call_rpc(&rpc_url_a, "rots_getAccountBalance", &format!("[\"{}\"]", alice_addr_hex)).await.unwrap();
    assert!(acc_a_alice.contains("79"), "Saldo O(1) Alice en Nodo A debe ser 79 ROTS: {}", acc_a_alice);

    let acc_b_bob = SimpleRpcClient::call_rpc(&rpc_url_b, "rots_getAccountBalance", &format!("[\"{}\"]", bob_addr_hex)).await.unwrap();
    assert!(acc_b_bob.contains("19"), "Saldo O(1) Bob en Nodo B debe ser 19 ROTS: {}", acc_b_bob);

    // 8. Verificación de Poda de 31 días y Preservación de Cabeceras
    let prune_resp = SimpleRpcClient::call_rpc(&rpc_url_a, "rots_getPruningStatus", "[]").await.unwrap();
    assert!(prune_resp.contains("\"retention_days\":31"));
    assert!(prune_resp.contains("\"headers_permanently_preserved\":true"));

    // Detener servidores RPC
    is_running.store(false, std::sync::atomic::Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(base_temp);
}
