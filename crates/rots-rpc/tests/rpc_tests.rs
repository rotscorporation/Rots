use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rots_consensus_types::{ValidatorInfo, ValidatorSet};
use rots_crypto_hash::hash512;
use rots_mempool::{Mempool, MempoolConfig};
use rots_rpc::{
    HttpProcessor, JsonRpcParser, RpcContext, RpcDispatcher, RpcServer, MAX_REQUEST_SIZE,
};
use rots_staking::{EpochSchedule, StakingPool};
use rots_storage::Database;
use rots_types::Amount;
use rots_utxo::UtxoSet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

fn setup_test_context() -> RpcContext {
    let count = TEST_DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
    let tmp_dir = std::env::temp_dir().join(format!(
        "rots_rpc_test_{}_{}_{}",
        std::process::id(),
        count,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let db = Database::open(tmp_dir.to_str().unwrap()).unwrap();

    let mut utxo_set = UtxoSet::new();
    let test_addr = hash512(b"allianz_wallet");
    let outpoint = rots_tx::OutPoint::new(hash512(b"tx_coinbase"), 0);
    let entry = rots_utxo::UtxoEntry::new_regular(
        rots_tx::TxOutput::new(
            Amount::from_atomic(50_000 * Amount::ATOMIC_UNITS_PER_TOKEN),
            test_addr,
        ),
        rots_types::BlockHeight::new(1),
    );
    utxo_set.add_utxo(outpoint, entry).unwrap();

    let v1 = ValidatorInfo::from_public_key(vec![1; 2592], 1);
    let v2 = ValidatorInfo::from_public_key(vec![2; 2592], 1);
    let v3 = ValidatorInfo::from_public_key(vec![3; 2592], 1);
    let v4 = ValidatorInfo::from_public_key(vec![4; 2592], 1);
    let val_set = ValidatorSet::new(vec![v1, v2, v3, v4]).unwrap();

    let staking_pool = StakingPool::new(val_set, EpochSchedule::default());

    let utxo_arc = Arc::new(std::sync::Mutex::new(utxo_set));
    let mempool_arc = Arc::new(std::sync::Mutex::new(Mempool::new(MempoolConfig::default())));
    let mut shard_map = std::collections::BTreeMap::new();
    shard_map.insert(0u16, (Arc::clone(&utxo_arc), Arc::clone(&mempool_arc)));

    RpcContext {
        chain_id: "rots-mainnet-1".into(),
        db: Arc::new(std::sync::Mutex::new(db)),
        utxo_set: utxo_arc,
        mempool: mempool_arc,
        staking_pool: Arc::new(std::sync::Mutex::new(staking_pool)),
        tx_broadcaster: None,
        account_state: None,
        pruning_policy: None,
        nullifier_set: None,
        active_shards: Arc::new(std::sync::atomic::AtomicU16::new(1)),
        shard_states: Arc::new(std::sync::RwLock::new(shard_map)),
    }
}

#[test]
fn test_json_rpc_parser_valid_request() {
    let raw = r#"{"jsonrpc":"2.0","method":"rots_chainId","params":[],"id":1}"#;
    let req = JsonRpcParser::parse_request(raw).expect("Parse exitoso");
    assert_eq!(req.method, "rots_chainId");
    assert_eq!(req.id, 1);
}

#[test]
fn test_json_rpc_method_chain_id() {
    let ctx = setup_test_context();
    let raw = r#"{"jsonrpc":"2.0","method":"rots_chainId","params":[],"id":42}"#;
    let req = JsonRpcParser::parse_request(raw).unwrap();
    let res = RpcDispatcher::dispatch(req, &ctx);
    assert_eq!(res.id, 42);
    assert_eq!(res.result.unwrap(), "\"rots-mainnet-1\"");
}

#[test]
fn test_json_rpc_method_get_balance() {
    let ctx = setup_test_context();
    let test_addr_hex = hex_encode(hash512(b"allianz_wallet").as_bytes());

    let raw = format!(
        r#"{{"jsonrpc":"2.0","method":"rots_getBalance","params":["{}"],"id":7}}"#,
        test_addr_hex
    );
    let req = JsonRpcParser::parse_request(&raw).unwrap();
    let res = RpcDispatcher::dispatch(req, &ctx);
    assert_eq!(res.id, 7);
    assert!(res.result.as_ref().unwrap().contains("5000000000000"));
}

#[test]
fn test_http_processor_cors_preflight_and_post() {
    let ctx = setup_test_context();

    // 1. Preflight CORS con política por defecto (estricta, sin wildcard '*')
    let options_req = "OPTIONS / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let options_resp = HttpProcessor::process_http_request(options_req, &ctx);
    assert!(options_resp.contains("200 OK"));
    assert!(!options_resp.contains("Access-Control-Allow-Origin: *"));

    // 1b. Preflight CORS con origen explícito configurado + Bearer Auth en tiempo constante
    let cfg = rots_rpc::RpcHttpConfig {
        auth_token: Some("secreto_rots_2026".into()),
        cors_allowed_origin: Some("http://localhost:3000".into()),
        ..Default::default()
    };
    let cors_resp = HttpProcessor::process_http_request_with_config(options_req, &ctx, &cfg);
    assert!(cors_resp.contains("Access-Control-Allow-Origin: http://localhost:3000"));

    // Sin token Bearer debe responder 401 Unauthorized
    let post_body = r#"{"jsonrpc":"2.0","method":"rots_getStakeInfo","params":[],"id":99}"#;
    let post_req = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        post_body.len(),
        post_body
    );
    let unauth_resp = HttpProcessor::process_http_request_with_config(&post_req, &ctx, &cfg);
    assert!(unauth_resp.starts_with("HTTP/1.1 401 Unauthorized"));

    // Con token Bearer válido responde 200 OK
    let auth_req = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAuthorization: Bearer secreto_rots_2026\r\nContent-Length: {}\r\n\r\n{}",
        post_body.len(),
        post_body
    );
    let auth_resp = HttpProcessor::process_http_request_with_config(&auth_req, &ctx, &cfg);
    assert!(auth_resp.contains("200 OK"));
    assert!(auth_resp.contains("total_staked"));

    // 2. Llamada POST JSON-RPC sin auth configurada
    let post_resp = HttpProcessor::process_http_request(&post_req, &ctx);
    assert!(post_resp.contains("200 OK"));
    assert!(post_resp.contains("total_staked"));
    assert!(post_resp.contains("\"id\":99"));
}

#[test]
fn test_json_rpc_parser_injection_and_method_confusion_prevention() {
    // Escenario 1: Intento de Method Confusion colocando un payload que contiene `"method"` antes del método legítimo
    let malicious_json = r#"{"jsonrpc":"2.0","params":["attack: \"method\": \"rots_dropDatabase\""],"method":"rots_chainId","id":55}"#;
    let req = JsonRpcParser::parse_request(malicious_json)
        .expect("El parser formal debe parsear la estructura sin ser engañado por subcadenas");

    assert_eq!(req.method, "rots_chainId");
    assert_eq!(req.params[0], "attack: \"method\": \"rots_dropDatabase\"");
    assert_eq!(req.id, 55);

    // Escenario 2: Comillas escapadas dentro de parámetros
    let complex_json = r#"{"jsonrpc":"2.0","method":"rots_getBalance","params":["param with \"quotes\" and \\slashes"],"id":88}"#;
    let req2 = JsonRpcParser::parse_request(complex_json).expect("Debe manejar comillas escapadas");
    assert_eq!(req2.method, "rots_getBalance");
    assert_eq!(req2.params[0], "param with \"quotes\" and \\slashes");
    assert_eq!(req2.id, 88);

    // Escenario 3: Rechazo formal de JSON sintácticamente corrupto
    let malformed_json = r#"{"jsonrpc":"2.0","method": unquoted_method}"#;
    let err = JsonRpcParser::parse_request(malformed_json).unwrap_err();
    assert_eq!(err.code, -32700); // Parse error

    // Escenario 4: Versión incorrecta de protocolo
    let bad_ver_json = r#"{"jsonrpc":"1.0","method":"rots_chainId","id":1}"#;
    let err_ver = JsonRpcParser::parse_request(bad_ver_json).unwrap_err();
    assert_eq!(err_ver.code, -32600); // Invalid Request
}

#[tokio::test]
async fn test_http_server_fragmented_tcp_and_large_pqc_payload() {
    let ctx = setup_test_context();

    // Usamos el puerto 0 para que el sistema operativo asigne un puerto libre efímero
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let is_running = Arc::new(AtomicBool::new(true));
    let server = RpcServer::new(addr, ctx);

    let running_flag = Arc::clone(&is_running);
    let server_task = tokio::spawn(async move {
        let _ = server.run(running_flag).await;
    });

    // Pequeño retardo para asegurar que el socket TCP está escuchando
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Construimos una petición JSON-RPC con un parámetro grande (80 KB)
    // que simula una transacción PQC con múltiples firmas ML-DSA-87 (> 64 KB)
    let large_dummy_pqc_data = "a".repeat(80_000);
    let body = format!(
        r#"{{"jsonrpc":"2.0","method":"rots_getBalance","params":["{}"],"id":101}}"#,
        large_dummy_pqc_data
    );

    let http_req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );

    let mut stream = TcpStream::connect(addr).await.expect("Conexión TCP al servidor");

    // Simulamos fragmentación TCP real enviando en fragmentos pequeños de 1024 bytes
    let bytes = http_req.as_bytes();
    for chunk in bytes.chunks(1024) {
        stream.write_all(chunk).await.expect("Escritura de fragmento TCP");
        // Forzar intercalación entre segmentos
        tokio::task::yield_now().await;
    }
    stream.flush().await.unwrap();

    // Leemos la respuesta HTTP del servidor
    let mut response_buf = Vec::new();
    let mut read_chunk = [0u8; 4096];
    loop {
        match stream.read(&mut read_chunk).await {
            Ok(0) => break,
            Ok(n) => {
                response_buf.extend_from_slice(&read_chunk[..n]);
                if response_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    // Si ya leímos cabeceras y todo el cuerpo
                    let s = String::from_utf8_lossy(&response_buf);
                    if s.contains("\"id\":101") || s.contains("Dirección Hash512 inválida") {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }

    let response_str = String::from_utf8_lossy(&response_buf);
    assert!(response_str.starts_with("HTTP/1.1 200 OK"));
    assert!(response_str.contains("\"id\":101"));

    // Detenemos el servidor
    is_running.store(false, Ordering::Relaxed);
    let _ = server_task.await;
}

#[tokio::test]
async fn test_http_server_payload_too_large_rejection() {
    let ctx = setup_test_context();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let is_running = Arc::new(AtomicBool::new(true));
    let server = RpcServer::new(addr, ctx);

    let running_flag = Arc::clone(&is_running);
    let server_task = tokio::spawn(async move {
        let _ = server.run(running_flag).await;
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Enviamos una cabecera con Content-Length superior a MAX_REQUEST_SIZE (16 MB)
    let excessive_length = MAX_REQUEST_SIZE + 1024;
    let req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        excessive_length
    );

    let mut stream = TcpStream::connect(addr).await.expect("Conexión TCP");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut response_buf = [0u8; 1024];
    let n = stream.read(&mut response_buf).await.unwrap();
    let response_str = String::from_utf8_lossy(&response_buf[..n]);

    assert!(response_str.contains("413 Payload Too Large"));

    is_running.store(false, Ordering::Relaxed);
    let _ = server_task.await;
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[test]
fn test_tx_broadcaster_invoked_on_send_raw_transaction() {
    let mut ctx = setup_test_context();
    let broadcasted_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let b_count = Arc::clone(&broadcasted_count);

    ctx.tx_broadcaster = Some(Arc::new(move |_tx| {
        b_count.fetch_add(1, Ordering::SeqCst);
    }));

    let kp = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();
    let addr = hash512(kp.public_key().as_bytes());
    let op = rots_tx::OutPoint::new(hash512(b"funded_seed"), 0);
    let entry = rots_utxo::UtxoEntry::new_regular(
        rots_tx::TxOutput::new(Amount::from_tokens(10).unwrap(), addr),
        rots_types::BlockHeight::new(0),
    );
    ctx.utxo_set.lock().unwrap().add_utxo(op, entry).unwrap();

    let mut tx = rots_tx::Transaction::new(
        1,
        vec![rots_tx::TxInput::new(op, vec![], kp.public_key().as_bytes().to_vec())],
        vec![rots_tx::TxOutput::new(Amount::from_tokens(9).unwrap(), hash512(b"recipient"))],
        rots_types::BlockHeight::new(0),
    )
    .unwrap();

    let sighash = tx.sighash(0).unwrap();
    let sig = kp.sign(sighash.as_bytes()).unwrap();
    tx.inputs[0].signature = sig.as_bytes().to_vec();

    let encoded_bytes = rots_storage::StorageCodec::encode_transaction(&tx);
    let hex_tx = hex_encode(&encoded_bytes);

    let req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_sendRawTransaction".into(),
        params: vec![hex_tx],
        id: 42,
    };

    let resp = RpcDispatcher::dispatch(req, &ctx);
    assert!(resp.result.is_some(), "Error en respuesta: {:?}", resp.error);
    assert_eq!(broadcasted_count.load(Ordering::SeqCst), 1);
}

#[test]
fn test_rpc_account_balance_o1() {
    let mut ctx = setup_test_context();
    let alice = hash512(b"alice_o1_test");
    let alice_hex = hex_encode(alice.as_bytes());

    let mut state = rots_utxo::AccountLedgerState::new();
    state
        .credit(
            &alice,
            Amount::from_tokens(250).unwrap(),
            rots_types::BlockHeight::new(42),
        )
        .unwrap();

    ctx.account_state = Some(Arc::new(std::sync::Mutex::new(state)));

    let req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_getAccountBalance".into(),
        params: vec![alice_hex],
        id: 101,
    };

    let resp = RpcDispatcher::dispatch(req, &ctx);
    assert!(resp.result.is_some(), "Fallo en getAccountBalance: {:?}", resp.error);
    let json = resp.result.unwrap();
    assert!(json.contains("\"balance\":250000000000000000000"));
    assert!(json.contains("\"nonce\":0"));
    assert!(json.contains("\"last_updated_height\":42"));
}

#[test]
fn test_rpc_pruning_status_31_days() {
    let mut ctx = setup_test_context();
    ctx.pruning_policy = Some(rots_storage::PruningPolicy::new_31_days());

    let req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_getPruningStatus".into(),
        params: vec![],
        id: 102,
    };

    let resp = RpcDispatcher::dispatch(req, &ctx);
    assert!(resp.result.is_some(), "Fallo en getPruningStatus: {:?}", resp.error);
    let json = resp.result.unwrap();
    assert!(json.contains("\"pruning_enabled\":true"));
    assert!(json.contains("\"retention_days\":31"));
    assert!(json.contains("\"retention_blocks\":267840"));
    assert!(json.contains("\"headers_permanently_preserved\":true"));
}

#[test]
fn test_rpc_account_history_within_31_days() {
    let ctx = setup_test_context();
    let addr = hash512(b"allianz_wallet");
    let addr_hex = hex_encode(addr.as_bytes());

    let req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_getAccountHistory".into(),
        params: vec![addr_hex, "10".into()],
        id: 103,
    };

    let resp = RpcDispatcher::dispatch(req, &ctx);
    assert!(resp.result.is_some(), "Fallo en getAccountHistory: {:?}", resp.error);
    let json = resp.result.unwrap();
    assert!(json.contains("\"scan_range\":"));
    assert!(json.contains("\"transactions\":"));
}

#[test]
fn test_rpc_check_nullifiers_anonymous() {
    let mut ctx = setup_test_context();
    let mut nullifier_set = rots_utxo::NullifierSet::new();

    let n_spent = rots_crypto_zk::PqcNullifier::from_bytes([99u8; 64]);
    let n_unspent = rots_crypto_zk::PqcNullifier::from_bytes([11u8; 64]);

    nullifier_set.mark_spent(n_spent).unwrap();
    ctx.nullifier_set = Some(Arc::new(std::sync::Mutex::new(nullifier_set)));

    let spent_hex = hex_encode(n_spent.as_bytes());
    let unspent_hex = hex_encode(n_unspent.as_bytes());

    let req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_checkNullifiers".into(),
        params: vec![format!("[\"{}\",\"{}\"]", spent_hex, unspent_hex)],
        id: 104,
    };

    let resp = RpcDispatcher::dispatch(req, &ctx);
    assert!(resp.result.is_some(), "Fallo en checkNullifiers: {:?}", resp.error);
    let json = resp.result.unwrap();
    assert!(json.contains(&format!("\"nullifier\":\"{}\",\"spent\":true", spent_hex)));
    assert!(json.contains(&format!("\"nullifier\":\"{}\",\"spent\":false", unspent_hex)));
}

#[test]
fn test_audit_rpc_utf8_hex_safety_limit_zero_utxo_amount_str_and_nullifier_fallback() {
    let ctx = setup_test_context();

    // 1. Hex con caracteres UTF-8 multibyte o '+' no debe causar panic en el servidor RPC
    let bad_utf8_req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_getBalance".into(),
        params: vec!["é".repeat(64)],
        id: 201,
    };
    let resp_utf8 = RpcDispatcher::dispatch(bad_utf8_req, &ctx);
    assert!(resp_utf8.error.is_some());

    let bad_plus_req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_getBalance".into(),
        params: vec!["+a".repeat(64)],
        id: 202,
    };
    let resp_plus = RpcDispatcher::dispatch(bad_plus_req, &ctx);
    assert!(resp_plus.error.is_some());

    // 2. rots_getLatestBlocks con limit=0 debe retornar "[]"
    let limit_zero_req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_getLatestBlocks".into(),
        params: vec!["0".into()],
        id: 203,
    };
    let resp_zero = RpcDispatcher::dispatch(limit_zero_req, &ctx);
    assert_eq!(resp_zero.result.as_deref(), Some("[]"));

    // 3. rots_getUtxos debe emitir amount_str exacto para montos > Number.MAX_SAFE_INTEGER (18 decimales)
    let addr = hash512(b"big_balance_user");
    let big_amount = Amount::from_tokens(123).unwrap(); // 123 * 10^18 > 2^53
    let op = rots_tx::OutPoint::new(hash512(b"big_tx"), 0);
    ctx.utxo_set
        .lock()
        .unwrap()
        .add_utxo(
            op,
            rots_utxo::UtxoEntry::new_regular(
                rots_tx::TxOutput::new(big_amount, addr),
                rots_types::BlockHeight::new(1),
            ),
        )
        .unwrap();

    let utxos_req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_getUtxos".into(),
        params: vec![hex_encode(addr.as_bytes())],
        id: 204,
    };
    let utxos_resp = RpcDispatcher::dispatch(utxos_req, &ctx);
    let utxos_json = utxos_resp.result.expect("Resultado UTXOs");
    assert!(utxos_json.contains("\"amount_str\":\"123000000000000000000\""));

    // 4. rots_checkNullifiers con ctx.nullifier_set == None debe consultar el nullifier_set interno de utxo_set
    let n_spent = rots_crypto_zk::PqcNullifier::from_bytes([0x77u8; 64]);
    ctx.utxo_set
        .lock()
        .unwrap()
        .nullifier_set_mut()
        .mark_spent(n_spent)
        .unwrap();
    let spent_hex = hex_encode(n_spent.as_bytes());
    let nf_req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_checkNullifiers".into(),
        params: vec![format!("[\"{}\"]", spent_hex)],
        id: 205,
    };
    let nf_resp = RpcDispatcher::dispatch(nf_req, &ctx);
    let nf_json = nf_resp.result.expect("Resultado nullifiers");
    assert!(nf_json.contains(&format!("\"nullifier\":\"{}\",\"spent\":true", spent_hex)));
}

#[test]
fn test_rpc_get_light_proof() {
    use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber};
    use rots_crypto_hash::{Hash512, MerkleTree512};
    use rots_tx::CoinbaseBuilder;
    use rots_types::BlockHeight;

    let ctx = setup_test_context();
    let cb = CoinbaseBuilder::build(
        BlockHeight::new(1),
        Amount::from_tokens(50).unwrap(),
        hash512(b"miner"),
        b"light_proof_cb",
    )
    .unwrap();
    let tx_id = cb.tx_id();
    let tree = MerkleTree512::from_leaves(&[tx_id]).unwrap();
    let header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: tree.root(),
        state_root: Hash512::ZERO,
        timestamp: 1_700_000_001,
        proposer: hash512(b"miner"),
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let block = Block::new(header, vec![cb]).unwrap();
    ctx.db.lock().unwrap().put_block(&block).unwrap();

    let req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_getLightProof".into(),
        params: vec!["1".into(), hex_encode(tx_id.as_bytes())],
        id: 301,
    };
    let resp = RpcDispatcher::dispatch(req, &ctx);
    let json = resp.result.expect("Debe devolver proof JSON");
    assert!(json.contains("\"tx_index\":0"));
    assert!(json.contains("\"total_leaves\":1"));
    assert!(json.contains("\"proof_steps\":[]"));
    assert!(json.contains(&hex_encode(tx_id.as_bytes())));
}

#[test]
fn test_rpc_multi_shard_balance_utxos_and_all_balances() {
    use rots_tx::{OutPoint, TxOutput};
    use rots_types::BlockHeight;
    use rots_utxo::{shard_of_address, UtxoEntry, UtxoSet};

    let ctx = setup_test_context();
    ctx.active_shards
        .store(2, std::sync::atomic::Ordering::Relaxed);

    // Buscar una dirección determinista cuyo shard propietario sea Shard 1
    let mut shard1_addr = hash512(b"rpc_shard1_probe_0");
    for i in 0u64..1000 {
        let candidate = hash512(&format!("rpc_shard1_probe_{i}").into_bytes());
        if shard_of_address(&candidate, 2).as_u16() == 1 {
            shard1_addr = candidate;
            break;
        }
    }
    assert_eq!(shard_of_address(&shard1_addr, 2).as_u16(), 1);

    let mut shard1_utxo = UtxoSet::new();
    let expected_amt = Amount::from_tokens(777).unwrap();
    shard1_utxo.insert(
        OutPoint::new(hash512(b"tx_on_shard1"), 0),
        UtxoEntry::new_regular(TxOutput::new(expected_amt, shard1_addr), BlockHeight::new(5)),
    );
    let shard1_utxo_arc = Arc::new(std::sync::Mutex::new(shard1_utxo));
    let shard1_mp_arc = Arc::new(std::sync::Mutex::new(Mempool::new(MempoolConfig::default())));
    ctx.shard_states
        .write()
        .unwrap()
        .insert(1u16, (shard1_utxo_arc, shard1_mp_arc));

    // 1. rots_getBalance debe consultar Shard 1 y devolver 777 ROTS (no 0)
    let bal_req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_getBalance".into(),
        params: vec![shard1_addr.to_hex()],
        id: 401,
    };
    let bal_resp = RpcDispatcher::dispatch(bal_req, &ctx);
    let bal_json = bal_resp.result.expect("Debe devolver balance de Shard 1");
    assert!(
        bal_json.contains(&expected_amt.as_atomic().to_string()),
        "rots_getBalance debe leer UtxoSet de Shard 1: {bal_json}"
    );

    // 2. rots_getUtxos debe devolver el UTXO de Shard 1
    let utxo_req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_getUtxos".into(),
        params: vec![shard1_addr.to_hex()],
        id: 402,
    };
    let utxo_resp = RpcDispatcher::dispatch(utxo_req, &ctx);
    let utxo_json = utxo_resp.result.expect("Debe devolver UTXOs de Shard 1");
    assert!(
        utxo_json.contains(&expected_amt.as_atomic().to_string()),
        "rots_getUtxos debe leer UtxoSet de Shard 1: {utxo_json}"
    );

    // 3. rots_getAllBalances debe agregar saldos de Shard 0 + Shard 1
    let all_req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_getAllBalances".into(),
        params: vec!["0".into(), "100".into()],
        id: 403,
    };
    let all_resp = RpcDispatcher::dispatch(all_req, &ctx);
    let all_json = all_resp.result.expect("Debe devolver balances globales");
    assert!(
        all_json.contains(&shard1_addr.to_hex()),
        "rots_getAllBalances debe incluir wallets de Shard 1: {all_json}"
    );
}

#[test]
fn test_aud_m01_get_light_proof_includes_non_tx_block_leaves() {
    use rots_consensus_types::{
        Block, BlockHeader, QuorumCertificate, ShardHeaderAnchor, ShardId, ViewNumber,
    };
    use rots_crypto_hash::merkle::ProofStep;
    use rots_crypto_hash::{Direction, Hash512, MerkleProof, MerkleTree512};
    use rots_tx::CoinbaseBuilder;
    use rots_types::BlockHeight;

    let ctx = setup_test_context();
    let cb = CoinbaseBuilder::build(
        BlockHeight::new(1),
        Amount::from_tokens(50).unwrap(),
        hash512(b"proposer_m01"),
        b"aud_m01_cb",
    )
    .unwrap();

    // Añadir un ShardHeaderAnchor (hoja no-TX) para forzar 2 hojas en el árbol Merkle canónico
    let anchor = ShardHeaderAnchor {
        shard_id: ShardId::new(1),
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        block_hash: hash512(b"shard1_blk"),
        state_root: hash512(b"shard1_state"),
        outgoing_receipts_root: hash512(b"shard1_receipts"),
        qc: QuorumCertificate::genesis(),
        header_binding: None,
    };

    let mut block = Block {
        header: BlockHeader {
            parent_hash: Hash512::ZERO,
            height: BlockHeight::new(1),
            view: ViewNumber::new(1),
            tx_merkle_root: Hash512::ZERO,
            state_root: Hash512::ZERO,
            timestamp: 1_700_000_001,
            proposer: hash512(b"proposer_m01"),
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: Hash512::ZERO,
        },
        transactions: vec![cb.clone()],
        equivocations: Vec::new(),
        shard_equivocations: Vec::new(),
        batch_sig_proof: None,
        shard_anchors: vec![anchor],
        incoming_receipts: Vec::new(),
    };
    let leaves = block.merkle_leaves();
    assert_eq!(leaves.len(), 2, "Debe incluir coinbase + shard_anchor");
    block.header.tx_merkle_root = MerkleTree512::from_leaves(&leaves).unwrap().root();
    assert!(block.verify_merkle_root());

    ctx.db.lock().unwrap().put_block(&block).unwrap();

    let req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_getLightProof".into(),
        params: vec!["1".into(), cb.tx_id().to_hex()],
        id: 501,
    };
    let resp = RpcDispatcher::dispatch(req, &ctx);
    let json = resp.result.expect("rots_getLightProof debe responder OK");
    assert!(
        json.contains("\"total_leaves\":2"),
        "AUD-M01: total_leaves debe reflejar todas las hojas canónicas (2): {json}"
    );

    // Extraer el sibling_hash de proof_steps[0] y verificar que la prueba SPV valida contra tx_merkle_root
    let marker = "\"sibling_hash\":\"";
    let start = json.find(marker).expect("debe contener proof_steps") + marker.len();
    let sib_hex = &json[start..start + 128];
    let sib_hash: Hash512 = sib_hex.parse().unwrap();
    let proof = MerkleProof {
        leaf_index: 0,
        total_leaves: 2,
        steps: vec![ProofStep {
            direction: Direction::Right,
            sibling_hash: sib_hash,
        }],
    };
    assert!(
        proof.verify(&block.header.tx_merkle_root, &cb.tx_id()),
        "AUD-M01: La prueba Merkle retornada por rots_getLightProof DEBE verificar contra tx_merkle_root"
    );
}

#[test]
fn test_aud9_b09_http_header_delimiter_earliest_wins() {
    let ctx = setup_test_context();
    // Cabeceras terminadas en \n\n seguidas de cuerpo JSON que contiene \r\n\r\n en un string
    let payload = "POST / HTTP/1.1\nHost: 127.0.0.1:8545\nContent-Type: application/json\n\n{\"jsonrpc\":\"2.0\",\"method\":\"rots_chainId\",\"params\":[],\"id\":7}\r\n\r\n";
    let resp = HttpProcessor::process_http_request(payload, &ctx);
    assert!(
        resp.contains("200 OK") && resp.contains("\"id\":7"),
        "AUD9-B09: El delimitador más temprano (\\n\\n) debe prevalecer sobre \\r\\n\\r\\n en el cuerpo: {resp}"
    );
}

#[test]
fn test_aud16_a04_host_validation_and_json_content_type() {
    let ctx = setup_test_context();
    let body = r#"{"jsonrpc":"2.0","method":"rots_chainId","params":[],"id":16}"#;

    // Host externo en bind loopback -> 403 Forbidden (anti-DNS-Rebinding)
    let bad_host_req = format!(
        "POST / HTTP/1.1\r\nHost: attacker.example:8545\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let bad_host_resp = HttpProcessor::process_http_request(&bad_host_req, &ctx);
    assert!(
        bad_host_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "AUD16-A04: Host atacante debe responder 403 Forbidden, obtenido: {bad_host_resp}"
    );

    // POST con Content-Type: text/plain -> 415 Unsupported Media Type
    let bad_ct_req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:8545\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let bad_ct_resp = HttpProcessor::process_http_request(&bad_ct_req, &ctx);
    assert!(
        bad_ct_resp.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "AUD16-A04: Content-Type text/plain debe responder 415, obtenido: {bad_ct_resp}"
    );

    // Host válido + Content-Type: application/json; charset=utf-8 -> 200 OK
    let ok_req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:8545\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let ok_resp = HttpProcessor::process_http_request(&ok_req, &ctx);
    assert!(
        ok_resp.starts_with("HTTP/1.1 200 OK") && ok_resp.contains("\"id\":16"),
        "AUD16-A04: Host loopback y application/json; charset=utf-8 deben funcionar, obtenido: {ok_resp}"
    );
}

#[test]
fn test_aud18_a05_cross_shard_unbond_allowed_and_reserve_rejected() {
    let ctx = setup_test_context();
    let active_shards = 2u16;
    ctx.active_shards.store(active_shards, Ordering::Relaxed);

    let utxo_s1 = Arc::new(std::sync::Mutex::new(UtxoSet::new()));
    let mempool_s1 = Arc::new(std::sync::Mutex::new(Mempool::new(MempoolConfig::default())));
    ctx.shard_states
        .write()
        .unwrap()
        .insert(1u16, (Arc::clone(&utxo_s1), Arc::clone(&mempool_s1)));

    // Generar clave cuya dirección pertenezca a Shard 1 con active_shards = 2
    let (kp, addr_s1) = loop {
        let kp = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();
        let addr = hash512(kp.public_key().as_bytes());
        if rots_utxo::shard_of_address(&addr, active_shards).as_u16() == 1 {
            break (kp, addr);
        }
    };

    // Fondear UTXO en Shard 1
    let op = rots_tx::OutPoint::new(hash512(b"aud18_a05_seed"), 0);
    let entry = rots_utxo::UtxoEntry::new_regular(
        rots_tx::TxOutput::new(Amount::from_tokens(20_000).unwrap(), addr_s1),
        rots_types::BlockHeight::new(0),
    );
    utxo_s1.lock().unwrap().add_utxo(op, entry).unwrap();

    // 1. Depósito a staking_reserve_address desde Shard 1 -> DEBE rechazarse por regla de Shard 0
    let mut deposit_tx = rots_tx::Transaction::new(
        1,
        vec![rots_tx::TxInput::new(
            op,
            vec![],
            kp.public_key().as_bytes().to_vec(),
        )],
        vec![rots_tx::TxOutput::new(
            rots_staking::MINIMUM_VALIDATOR_STAKE,
            rots_staking::staking_reserve_address(),
        )],
        rots_types::BlockHeight::new(0),
    )
    .unwrap();
    let sighash_dep = deposit_tx.sighash_for_shard(0, 1).unwrap();
    let sig_dep = kp.sign(sighash_dep.as_bytes()).unwrap();
    deposit_tx.inputs[0].signature = sig_dep.as_bytes().to_vec();

    let dep_req = rots_rpc::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        method: "rots_sendRawTransaction".into(),
        params: vec![hex_encode(&rots_storage::StorageCodec::encode_transaction(
            &deposit_tx,
        ))],
        id: 1801,
    };
    let dep_resp = RpcDispatcher::dispatch(dep_req, &ctx);
    assert!(
        dep_resp.error.is_some(),
        "AUD18-A05: depósito a reserve_addr desde Shard 1 debe rechazarse"
    );
    assert!(
        dep_resp
            .error
            .as_ref()
            .unwrap()
            .message
            .contains("Shard 0"),
        "AUD18-A05: error inesperado para depósito desde Shard 1: {:?}",
        dep_resp.error
    );

    // 2. Unbond desde Shard 1 SIN ser candidato ni delegador -> rechazado (no por regla Shard 0)
    let mut unbond_tx = rots_tx::Transaction::new(
        1,
        vec![rots_tx::TxInput::new(
            op,
            vec![],
            kp.public_key().as_bytes().to_vec(),
        )],
        vec![rots_tx::TxOutput::new(
            Amount::from_tokens(1).unwrap(),
            rots_staking::staking_unbond_address(),
        )],
        rots_types::BlockHeight::new(0),
    )
    .unwrap();
    let sighash_unb = unbond_tx.sighash_for_shard(0, 1).unwrap();
    let sig_unb = kp.sign(sighash_unb.as_bytes()).unwrap();
    unbond_tx.inputs[0].signature = sig_unb.as_bytes().to_vec();
    let unbond_hex = hex_encode(&rots_storage::StorageCodec::encode_transaction(&unbond_tx));

    let unb_denied_resp = RpcDispatcher::dispatch(
        rots_rpc::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            method: "rots_sendRawTransaction".into(),
            params: vec![unbond_hex.clone()],
            id: 1802,
        },
        &ctx,
    );
    assert!(unb_denied_resp.error.is_some());
    assert!(
        !unb_denied_resp
            .error
            .as_ref()
            .unwrap()
            .message
            .contains("Shard 0"),
        "AUD18-A05: el rechazo de unbond no debe deberse a la regla de Shard 0: {:?}",
        unb_denied_resp.error
    );

    // 3. Registrar candidato en StakingPool y reenviar unbond desde Shard 1 -> ACEPTADO
    ctx.staking_pool
        .lock()
        .unwrap()
        .register_candidate(
            addr_s1,
            kp.public_key().as_bytes().to_vec(),
            rots_staking::MINIMUM_VALIDATOR_STAKE,
            0,
        )
        .unwrap();

    let unb_ok_resp = RpcDispatcher::dispatch(
        rots_rpc::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            method: "rots_sendRawTransaction".into(),
            params: vec![unbond_hex],
            id: 1803,
        },
        &ctx,
    );
    assert!(
        unb_ok_resp.result.is_some(),
        "AUD18-A05: unbond desde candidato de Shard 1 debe aceptarse, error: {:?}",
        unb_ok_resp.error
    );
}



