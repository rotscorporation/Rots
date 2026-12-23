//! Prueba de integración extremo a extremo para el subsistema de red P2P de ROTS.

use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::time::timeout;

use rots_consensus_types::{ViewNumber, Vote};
use rots_crypto_hash::hash512;
use rots_network::service::{NetworkConfig, NetworkEvent, NetworkServer};
use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};

async fn get_free_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr
}

#[tokio::test]
async fn test_p2p_handshake_and_bidirectional_gossip() {
    let genesis_hash = hash512(b"ROTS_GENESIS_SHARED_CHAIN");

    let addr1 = get_free_port().await;
    let addr2 = get_free_port().await;

    let config1 = NetworkConfig {
        listen_addr: addr1,
        genesis_hash,
        initial_height: BlockHeight::new(10),
        ping_interval_secs: 5,
        max_peers: 50,
        tor_only: false,
        require_peer_auth: false,
        allowed_committee_ids: Vec::new(),
        ..Default::default()
    };

    let config2 = NetworkConfig {
        listen_addr: addr2,
        genesis_hash,
        initial_height: BlockHeight::new(10),
        ping_interval_secs: 5,
        max_peers: 50,
        tor_only: false,
        require_peer_auth: false,
        allowed_committee_ids: Vec::new(),
        ..Default::default()
    };

    let (server1, handle1, mut event_rx1) = NetworkServer::new(config1, 100);
    let (server2, handle2, mut event_rx2) = NetworkServer::new(config2, 100);

    // Iniciar ambos servidores en segundo plano
    tokio::spawn(async move {
        let _ = server1.run().await;
    });

    tokio::spawn(async move {
        let _ = server2.run().await;
    });

    // Pequeña pausa para asegurar que el listener del servidor 1 esté listo
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Servidor 2 inicia conexión hacia Servidor 1
    handle2.connect_peer(addr1).await.expect("Comando de conexión enviado");

    // Ambos nodos deben recibir el evento `PeerConnected`
    let ev1 = timeout(Duration::from_secs(5), event_rx1.recv())
        .await
        .expect("Timeout esperando conexión en nodo 1")
        .expect("Evento disponible");

    assert!(matches!(ev1, NetworkEvent::PeerConnected { .. }));

    let ev2 = timeout(Duration::from_secs(5), event_rx2.recv())
        .await
        .expect("Timeout esperando conexión en nodo 2")
        .expect("Evento disponible");

    assert!(matches!(ev2, NetworkEvent::PeerConnected { .. }));

    // 1. Nodo 1 difunde una transacción vía Gossip
    let tx = Transaction::new(
        1,
        vec![TxInput::new(
            OutPoint::new(hash512(b"PREV_OUTPUT"), 0),
            vec![10, 20, 30],
            vec![40, 50, 60],
        )],
        vec![TxOutput::new(
            Amount::from_tokens(25).unwrap(),
            hash512(b"RECIPIENT_ADDR"),
        )],
        BlockHeight::new(0),
    ).unwrap();

    handle1.broadcast_tx(tx.clone()).await.expect("Difusión de Tx");

    // Nodo 2 debe recibir la Tx vía gossip
    let received_tx_event = timeout(Duration::from_secs(5), event_rx2.recv())
        .await
        .expect("Timeout esperando Tx en nodo 2")
        .expect("Evento disponible");

    match received_tx_event {
        NetworkEvent::TxReceived { tx: r_tx, .. } => {
            assert_eq!(r_tx.tx_id(), tx.tx_id());
        }
        other => panic!("Se esperaba TxReceived pero se obtuvo {:?}", other),
    }

    // 2. Nodo 2 difunde un voto BFT vía Gossip
    let vote = Vote {
        block_hash: hash512(b"PROPOSED_BLOCK_HASH"),
        view: ViewNumber::new(1),
        height: BlockHeight::new(11),
        voter: hash512(b"VALIDATOR_PQC_PUBKEY"),
        signature: vec![1u8; 64],
    };

    handle2.broadcast_vote(vote.clone()).await.expect("Difusión de Voto");

    // Nodo 1 debe recibir el voto vía gossip
    let received_vote_event = timeout(Duration::from_secs(5), event_rx1.recv())
        .await
        .expect("Timeout esperando Voto en nodo 1")
        .expect("Evento disponible");

    match received_vote_event {
        NetworkEvent::VoteReceived { vote: r_vote, .. } => {
            assert_eq!(r_vote.digest(), vote.digest());
        }
        other => panic!("Se esperaba VoteReceived pero se obtuvo {:?}", other),
    }
}

#[tokio::test]
async fn test_max_peers_limit_enforcement() {
    let genesis_hash = hash512(b"ROTS_GENESIS_MAX_PEERS");

    let addr_server = get_free_port().await;
    let addr_peer1 = get_free_port().await;
    let addr_peer2 = get_free_port().await;

    // Servidor con límite estricto de max_peers: 1
    let config_server = NetworkConfig {
        listen_addr: addr_server,
        genesis_hash,
        initial_height: BlockHeight::new(1),
        ping_interval_secs: 5,
        max_peers: 1,
        tor_only: false,
        require_peer_auth: false,
        allowed_committee_ids: Vec::new(),
        ..Default::default()
    };

    let config_peer1 = NetworkConfig {
        listen_addr: addr_peer1,
        genesis_hash,
        initial_height: BlockHeight::new(1),
        ping_interval_secs: 5,
        max_peers: 10,
        tor_only: false,
        require_peer_auth: false,
        allowed_committee_ids: Vec::new(),
        ..Default::default()
    };

    let config_peer2 = NetworkConfig {
        listen_addr: addr_peer2,
        genesis_hash,
        initial_height: BlockHeight::new(1),
        ping_interval_secs: 5,
        max_peers: 10,
        tor_only: false,
        require_peer_auth: false,
        allowed_committee_ids: Vec::new(),
        ..Default::default()
    };

    let (server, _handle_server, mut event_rx_server) = NetworkServer::new(config_server, 100);
    let (p1, handle_p1, _event_rx_p1) = NetworkServer::new(config_peer1, 100);
    let (p2, handle_p2, _event_rx_p2) = NetworkServer::new(config_peer2, 100);

    tokio::spawn(async move { let _ = server.run().await; });
    tokio::spawn(async move { let _ = p1.run().await; });
    tokio::spawn(async move { let _ = p2.run().await; });

    tokio::time::sleep(Duration::from_millis(150)).await;

    // Primer peer se conecta exitosamente
    handle_p1.connect_peer(addr_server).await.unwrap();

    let connected_event = timeout(Duration::from_secs(3), event_rx_server.recv())
        .await
        .expect("Timeout esperando conexión de peer 1")
        .expect("Evento disponible");

    match connected_event {
        NetworkEvent::PeerConnected { .. } => {}
        other => panic!("Se esperaba PeerConnected para peer 1, pero se obtuvo {:?}", other),
    }

    // Segundo peer intenta conectarse al servidor que ya está lleno (max_peers: 1)
    handle_p2.connect_peer(addr_server).await.unwrap();

    // No debe haber un segundo evento PeerConnected en server; debe haber timeout
    let second_event = timeout(Duration::from_millis(600), event_rx_server.recv()).await;
    assert!(second_event.is_err(), "El servidor no debe aceptar más conexiones al alcanzar max_peers");
}

#[tokio::test]
async fn test_tor_control_add_onion_negotiation() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    // Crear servidor simulador de puerto de control de Tor (9051)
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();

        // 0. Recibir PROTOCOLINFO 1
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("PROTOCOLINFO"));
        write_half
            .write_all(b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n")
            .await
            .unwrap();

        // 1. Recibir AUTHENTICATE ""
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("AUTHENTICATE"));
        write_half.write_all(b"250 OK\r\n").await.unwrap();

        // 2. Recibir ADD_ONION
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("ADD_ONION"));

        let resp = b"250-ServiceID=rotsval2xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n250-PrivateKey=ED25519-V3:mock_secret_key_bytes_1234567890\r\n250 OK\r\n";
        write_half.write_all(resp).await.unwrap();
    });

    let target: SocketAddr = "127.0.0.1:9001".parse().unwrap();
    let info = rots_network::TorControlClient::setup_hidden_service(
        &control_addr.to_string(),
        None,
        None,
        9001,
        target,
    )
    .await
    .expect("setup_hidden_service exitoso");

    assert_eq!(
        info.onion_address,
        "rotsval2xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.onion"
    );
    assert_eq!(info.private_key, "ED25519-V3:mock_secret_key_bytes_1234567890");
    assert_eq!(info.virtual_port, 9001);
    assert_eq!(info.local_target, target);
}

#[tokio::test]
async fn test_tor_only_rejects_clearnet_and_safecookie_auth_works() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    // 1. Modo tor_only debe rechazar endpoints IP/DNS antes de abrir sockets
    let err = rots_network::PeerConnector::connect_with_policy("127.0.0.1:9001", true)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("tor_only"));

    // 2. Handshake SAFECOOKIE completo con verificación HMAC-SHA256 bidireccional
    let cookie = [0x42u8; 32];
    let cookie_path = std::env::temp_dir().join("rots_test_safecookie.authcookie");
    std::fs::write(&cookie_path, cookie).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = listener.local_addr().unwrap();
    let cookie_path_srv = cookie_path.clone();

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();

        // PROTOCOLINFO
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("PROTOCOLINFO"));
        let proto_resp = format!(
            "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=SAFECOOKIE,COOKIE COOKIEFILE=\"{}\"\r\n250 OK\r\n",
            cookie_path_srv.display().to_string().replace('\\', "\\\\")
        );
        write_half.write_all(proto_resp.as_bytes()).await.unwrap();

        // AUTHCHALLENGE SAFECOOKIE <client_nonce>
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let client_nonce_hex = line.trim().strip_prefix("AUTHCHALLENGE SAFECOOKIE ").unwrap();
        let mut client_nonce = [0u8; 32];
        for i in 0..32 {
            client_nonce[i] = u8::from_str_radix(&client_nonce_hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        let server_nonce = [0x77u8; 32];

        let mut msg = Vec::new();
        msg.extend_from_slice(&cookie);
        msg.extend_from_slice(&client_nonce);
        msg.extend_from_slice(&server_nonce);

        let server_hash = rots_network::transport::tor_control::hmac_sha256(
            b"Tor safe cookie authentication server-to-controller hash",
            &msg,
        );
        let expected_client_hash = rots_network::transport::tor_control::hmac_sha256(
            b"Tor safe cookie authentication controller-to-server hash",
            &msg,
        );

        let to_hex = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
        let chall_resp = format!(
            "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
            to_hex(&server_hash),
            to_hex(&server_nonce)
        );
        write_half.write_all(chall_resp.as_bytes()).await.unwrap();

        // AUTHENTICATE <client_hash>
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim(), format!("AUTHENTICATE {}", to_hex(&expected_client_hash)));
        write_half.write_all(b"250 OK\r\n").await.unwrap();

        // ADD_ONION
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("ADD_ONION"));
        write_half
            .write_all(b"250-ServiceID=rotssafecookie123456789012345678901234567890123456\r\n250 OK\r\n")
            .await
            .unwrap();
    });

    let target: SocketAddr = "127.0.0.1:9001".parse().unwrap();
    let info = rots_network::TorControlClient::setup_hidden_service(
        &control_addr.to_string(),
        Some(&cookie_path),
        None,
        9001,
        target,
    )
    .await
    .expect("SAFECOOKIE setup_hidden_service exitoso");

    assert_eq!(
        info.onion_address,
        "rotssafecookie123456789012345678901234567890123456.onion"
    );
    let _ = std::fs::remove_file(&cookie_path);
}

#[tokio::test]
async fn test_zstd_frame_compression_and_i2p_sam_v3_transport_policy() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    // 1. Verificar compresión zstd en NetworkFrame (> 512 bytes) y roundtrip exacto
    let payload = vec![0x42u8; 4096];
    let frame = rots_network::NetworkFrame::new(0x21, payload.clone()).unwrap();
    let mut compressed = frame.compress_if_beneficial();
    assert!(
        (compressed.message_type & rots_network::codec::frame::FRAME_COMPRESSED_FLAG) != 0,
        "El frame repetitivo de 4 KiB debe marcarse como comprimido zstd"
    );
    assert!(
        compressed.payload.len() < payload.len() / 4,
        "zstd debe comprimir significativamente payloads repetitivos"
    );
    compressed.decompress_if_needed().unwrap();
    assert_eq!(compressed.message_type, 0x21);
    assert_eq!(compressed.payload, payload);

    // 2. Verificar que TransportMode::I2pOnly rechaza clearnet y .onion (anti-fuga de IP)
    let err_clearnet = rots_network::PeerConnector::connect_with_transport(
        "1.2.3.4:9001",
        rots_network::TransportMode::I2pOnly,
        None,
        None,
    )
    .await;
    assert!(err_clearnet.is_err());
    let err_onion = rots_network::PeerConnector::connect_with_transport(
        "rotssafecookie123456789012345678901234567890123456.onion:9001",
        rots_network::TransportMode::I2pOnly,
        None,
        None,
    )
    .await;
    assert!(err_onion.is_err());

    // 3. Verificar separación de subredes virtuales Tor (127.128.0.0/10) vs I2P (127.192.0.0/10)
    let i2p_vaddr = rots_network::PeerConnector::derive_i2p_virtual_addr(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p",
        9001,
    );
    match i2p_vaddr.ip() {
        std::net::IpAddr::V4(v4) => {
            assert_eq!(v4.octets()[0], 127);
            assert!(v4.octets()[1] >= 192);
        }
        _ => panic!("Se esperaba IPv4 virtual loopback para I2P"),
    }

    // 4. Negociación SAMv3 real contra puente TCP local (HELLO -> DEST GENERATE -> SESSION CREATE)
    let sam_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sam_addr = sam_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = sam_listener.accept().await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();

        // HELLO
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("HELLO VERSION"));
        write_half
            .write_all(b"HELLO REPLY RESULT=OK VERSION=3.1\n")
            .await
            .unwrap();

        // DEST GENERATE
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("DEST GENERATE SIGNATURE_TYPE=7"));
        write_half
            .write_all(b"DEST REPLY PUB=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= PRIV=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n")
            .await
            .unwrap();

        // SESSION CREATE
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("SESSION CREATE STYLE=STREAM ID=rots_test_sam"));
        write_half
            .write_all(b"SESSION STATUS RESULT=OK DESTINATION=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n")
            .await
            .unwrap();

        // Mantener abierto el socket de control SAM brevemente
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    });

    let session = rots_network::I2pSamSession::connect_and_create(
        &sam_addr.to_string(),
        "rots_test_sam",
        None::<&std::path::Path>,
    )
    .await
    .expect("I2pSamSession debe completar negociación SAMv3");

    assert!(session.info().b32_address.ends_with(".b32.i2p"));
    assert_eq!(session.info().b32_address.len(), 52 + ".b32.i2p".len());
}
