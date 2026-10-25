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

    RpcContext {
        chain_id: "rots-mainnet-1".into(),
        db: Arc::new(std::sync::Mutex::new(db)),
        utxo_set: Arc::new(std::sync::Mutex::new(utxo_set)),
        mempool: Arc::new(std::sync::Mutex::new(Mempool::new(MempoolConfig::default()))),
        staking_pool: Arc::new(std::sync::Mutex::new(staking_pool)),
        tx_broadcaster: None,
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

    // 1. Preflight CORS
    let options_req = "OPTIONS / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let options_resp = HttpProcessor::process_http_request(options_req, &ctx);
    assert!(options_resp.contains("200 OK"));
    assert!(options_resp.contains("Access-Control-Allow-Origin: *"));

    // 2. Llamada POST JSON-RPC
    let post_body = r#"{"jsonrpc":"2.0","method":"rots_getStakeInfo","params":[],"id":99}"#;
    let post_req = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
        post_body.len(),
        post_body
    );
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
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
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
