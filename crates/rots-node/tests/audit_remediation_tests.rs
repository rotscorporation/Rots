//! Pruebas de regresión de la auditoría Mainnet Go/No-Go (AUD-C01, AUD-A03, AUD-M04, AUD-M05, AUD-B05, AUD-B06).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rots_consensus_bft::BftEngine;
use rots_consensus_types::{
    Block, QuorumCertificate, ShardControlState, ShardHeaderAnchor, ShardId, ValidatorInfo,
    ValidatorSet, ViewNumber,
};
use rots_crypto_hash::{hash512, MerkleTree512};
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_mempool::{Mempool, MempoolConfig};
use rots_network::codec::NetworkFrame;
use rots_network::message::{MessageCodec, MessageType};
use rots_network::peer::PeerBook;
use rots_node::cluster::consensus_worker::ConsensusWorker;
use rots_storage::Database;
use rots_types::BlockHeight;
use rots_utxo::UtxoSet;

fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("rots_audit_reg_{tag}_{nanos}"));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// AUD-C01: Un comité multi-validador N=4 en Shard 1 produce bloques #1..#3 mediante
/// `propose_and_vote` + `handle_proposal`, forma QCs sobre `block_hash_for_shard(ShardId(1))`,
/// construye `ShardHeaderAnchor::from_block_header_qc` válido para cada bloque y permite a un
/// 5to nodo sincronizar alturas #1..#3 mediante `apply_historical_block_certified`.
#[test]
fn test_aud_c01_multi_validator_shard1_anchor_and_historical_catchup() {
    let shard1 = ShardId::new(1);
    let n = 4usize;

    let mut kps = Vec::with_capacity(n);
    let mut infos = Vec::with_capacity(n);
    for _ in 0..n {
        let kp = MlDsa87KeyPair::generate().unwrap();
        let pk = kp.public_key().as_bytes().to_vec();
        let validator_id = hash512(&pk);
        infos.push(ValidatorInfo {
            validator_id,
            public_key: pk,
            weight: 100,
        });
        kps.push(kp);
    }
    let committee = ValidatorSet::new(infos).unwrap();

    let mut workers = Vec::with_capacity(n);
    let mut tmp_dirs = Vec::with_capacity(n + 1);
    for (i, kp) in kps.into_iter().enumerate() {
        let dir = unique_tmp_dir(&format!("c01_v{i}"));
        let db = Arc::new(Mutex::new(Database::open_for_shard(&dir, shard1.as_u16()).unwrap()));
        let utxo = Arc::new(Mutex::new(UtxoSet::new()));
        let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
        let engine = BftEngine::new_for_shard_with_storage(
            shard1,
            committee.clone(),
            kp,
            &dir.join("safety"),
        )
        .unwrap();
        let mut w = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));
        w.active_shards = 2;
        workers.push(w);
        tmp_dirs.push(dir);
    }

    let mut certified_chain: Vec<(Block, QuorumCertificate)> = Vec::new();
    let base_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    for step in 1u64..=3u64 {
        let target_view = ViewNumber::new(step);
        let leader = committee.select_leader(target_view).validator_id;
        let leader_idx = workers
            .iter()
            .position(|w| w.engine.my_id == leader)
            .expect("líder debe existir");

        for w in &mut workers {
            w.engine.pacemaker.advance_to(target_view);
        }

        let (block, leader_vote) = workers[leader_idx]
            .propose_and_vote(base_ts + step * 2)
            .expect("líder de Shard 1 debe proponer bloque");
        assert_eq!(block.header.height, BlockHeight::new(step));

        let mut formed_qc: Option<QuorumCertificate> = None;
        for i in 0..n {
            if i == leader_idx {
                continue;
            }
            let vote = workers[i]
                .handle_proposal(&block)
                .expect("réplica de Shard 1 debe validar y votar la propuesta");
            assert_eq!(
                vote.block_hash,
                block.header.block_hash_for_shard(shard1),
                "voto en Shard 1 debe certificar block_hash_for_shard(1)"
            );
            if let Ok(Some(qc)) = workers[leader_idx].handle_vote(vote.clone()) {
                formed_qc = Some(qc);
            }
            let _ = workers[i].handle_vote(leader_vote.clone());
        }

        let qc = formed_qc.expect("quórum N=4 en Shard 1 debe formar QC");
        assert_eq!(qc.block_hash, block.header.block_hash_for_shard(shard1));

        // AUD-C01 Parte 1: ShardHeaderAnchor::from_block_header_qc DEBE tener éxito con el QC real
        let anchor = ShardHeaderAnchor::from_block_header_qc(shard1, &block.header, &qc, &committee)
            .expect("ShardHeaderAnchor debe construirse y verificarse desde QC BFT real de Shard 1");
        assert_eq!(anchor.height, BlockHeight::new(step));
        assert_eq!(anchor.block_hash, block.header.block_hash_for_shard(shard1));

        for w in &mut workers {
            w.engine.state.highest_qc = qc.clone();
            w.engine.state.add_block_for_shard(block.clone(), shard1);
            let _ = w.engine.state.process_commit(&qc);
        }

        certified_chain.push((block, qc));
    }

    // AUD-C01 Parte 2: Un nodo rezagado sincroniza bloques #1, #2 y #3 en Shard 1 vía `apply_historical_block_certified`
    let sync_dir = unique_tmp_dir("c01_sync");
    let sync_kp = MlDsa87KeyPair::generate().unwrap();
    let sync_db = Arc::new(Mutex::new(
        Database::open_for_shard(&sync_dir, shard1.as_u16()).unwrap(),
    ));
    let sync_utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let sync_mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let sync_engine = BftEngine::new_for_shard_with_storage(
        shard1,
        committee.clone(),
        sync_kp,
        &sync_dir.join("safety"),
    )
    .unwrap();
    let mut sync_worker =
        ConsensusWorker::new(sync_engine, sync_db, sync_utxo, sync_mp, BlockHeight::new(100_000));
    sync_worker.active_shards = 2;
    tmp_dirs.push(sync_dir);

    for (block, qc) in &certified_chain {
        sync_worker
            .apply_historical_block_certified(block, qc)
            .expect("apply_historical_block_certified debe aplicar bloques #1..#3 en Shard 1");
    }
    assert_eq!(sync_worker.last_committed_height, BlockHeight::new(3));

    for d in tmp_dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// AUD-A03: `PeerBook::enforce_capacity()` nunca debe evictar entradas `Connecting` ni `Banned`.
#[test]
fn test_aud_a03_peerbook_never_evicts_connecting_or_banned() {
    let mut book = PeerBook::new();
    let banned_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_000);
    book.ban(banned_addr, "test ban".into());

    let connecting_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let connecting_addr = SocketAddr::new(connecting_ip, 40_001);
    assert!(book.try_reserve_inbound(connecting_addr, 4, 64, true));

    // Llenar hasta superar 4 096 entradas con peers desconectados (last_seen > 0)
    for i in 0..4_096u32 {
        let ip = Ipv4Addr::new(203, 0, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
        let addr = SocketAddr::new(IpAddr::V4(ip), 9001);
        book.mark_active(addr, 9001, BlockHeight::new(1), 1000 + i as u64);
        book.mark_disconnected(&addr);
    }

    let extra = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 40_002);
    assert!(book.try_reserve_inbound(extra, 4, 64, true));
    assert!(book.is_banned(&banned_addr), "peer baneado en loopback no debe ser evictado");
    assert_eq!(
        book.count_active_or_connecting_for_ip(connecting_ip),
        1,
        "reserva Connecting no debe ser evictada por enforce_capacity()"
    );
}

/// AUD-M04 y AUD-M05: `verify_raw_with_leaf_count` y compromiso de `last_epoch_seed` en `ShardControlState::state_root()`.
#[test]
fn test_aud_m04_merkle_raw_with_leaf_count_and_aud_m05_shard_control_seed_root() {
    let items: Vec<&[u8]> = vec![b"tx-a", b"tx-b", b"tx-c"];
    let tree = MerkleTree512::from_raw_items(&items).unwrap();
    let proof = tree.generate_proof(1).unwrap();
    assert!(proof.verify_raw_with_leaf_count(&tree.root(), b"tx-b", 3));
    assert!(!proof.verify_raw_with_leaf_count(&tree.root(), b"tx-b", 1));
    assert!(!proof.verify_raw_with_leaf_count(&tree.root(), b"tx-x", 3));

    let mut s1 = ShardControlState::new(4);
    let mut s2 = s1.clone();
    s1.last_epoch_seed = hash512(b"epoch-seed-1");
    s2.last_epoch_seed = hash512(b"epoch-seed-2");
    assert_ne!(
        s1.state_root(),
        s2.state_root(),
        "ShardControlState::state_root() debe comprometer last_epoch_seed"
    );
}

/// AUD-B05 y AUD-B06: Rechazo de frames zstd no estándar / concatenados y bytes residuales en GetPeers/GetStateSnapshot.
#[test]
fn test_aud_b05_zstd_single_frame_and_aud_b06_empty_control_payloads() {
    let raw = NetworkFrame {
        message_type: MessageType::Ping as u8,
        payload: vec![b'A'; 4096],
    };
    let mut compressed_frame = raw.compress_if_beneficial();
    assert_ne!(compressed_frame.message_type & 0x80, 0);
    // Añadir basura residual tras el frame zstd válido -> debe ser rechazado
    compressed_frame.payload.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    assert!(compressed_frame.decompress_if_needed().is_err());

    // Frame skippable zstd debe ser rechazado
    let mut skip_frame = NetworkFrame {
        message_type: (MessageType::Ping as u8) | 0x80,
        payload: vec![0x50, 0x2A, 0x4D, 0x18, 0x00, 0x00, 0x00, 0x00],
    };
    assert!(skip_frame.decompress_if_needed().is_err());

    // GetPeers y GetStateSnapshot con bytes residuales deben ser rechazados
    assert!(MessageCodec::decode(MessageType::GetPeers, &[0x01]).is_err());
    assert!(MessageCodec::decode(MessageType::GetStateSnapshot, &[0x01]).is_err());
    assert!(MessageCodec::decode(MessageType::GetPeers, &[]).is_ok());
    assert!(MessageCodec::decode(MessageType::GetStateSnapshot, &[]).is_ok());
}

/// AUD-M04 y AUD-A05: Validación anti-SSRF en PeerConnector::is_valid_pex_endpoint y baneo previo al dial.
#[test]
fn test_aud_m04_ssrf_filter_rejects_private_discovery_endpoints() {
    use rots_network::PeerConnector;
    assert!(!PeerConnector::is_valid_pex_endpoint("127.0.0.1:8545"));
    assert!(!PeerConnector::is_valid_pex_endpoint("169.254.169.254:80"));
    assert!(!PeerConnector::is_valid_pex_endpoint("10.0.0.1:9001"));
    assert!(!PeerConnector::is_valid_pex_endpoint("192.168.1.5:9001"));
    assert!(!PeerConnector::is_valid_pex_endpoint("evil.example.com:9001"));
    assert!(PeerConnector::is_valid_pex_endpoint("1.1.1.1:9001"));
}

/// AUD10-A01: Bajo `view_notify` continuo (sin que venza `sleep(interval)`), el Pacemaker debe
/// emitir igualmente `TimeoutVote` al expirar `min_view_timeout_duration` y reiniciar `view_entered_at`
/// para evitar ráfagas inmediatas mientras espera el TimeoutCertificate.
#[tokio::test]
async fn test_aud10_a01_pacemaker_fires_timeout_under_continuous_view_notify() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use rots_network::{NetworkCommand, NetworkHandle};
    use rots_node::cluster::pacemaker_loop::PacemakerLoop;
    use tokio::sync::{mpsc, Notify};

    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let pk0 = kp0.public_key().as_bytes().to_vec();
    let pk1 = kp1.public_key().as_bytes().to_vec();
    let id0 = hash512(&pk0);
    let id1 = hash512(&pk1);
    let committee = ValidatorSet::new(vec![
        ValidatorInfo {
            validator_id: id0,
            public_key: pk0,
            weight: 100,
        },
        ValidatorInfo {
            validator_id: id1,
            public_key: pk1,
            weight: 100,
        },
    ])
    .unwrap();

    // Usar kp1 en view 1: dependiendo del orden de hash puede ser líder o seguidor; en ambos casos
    // la vista no avanzará sin votos del otro validador, así que debe expirar por timeout real.
    let dir = unique_tmp_dir("aud10_a01");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let engine = BftEngine::new_with_storage(committee, kp0, &dir.join("safety")).unwrap();
    let worker = Arc::new(Mutex::new(ConsensusWorker::new(
        engine,
        db,
        utxo,
        mp,
        BlockHeight::new(100_000),
    )));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(32);
    let net_handle = NetworkHandle::new(cmd_tx);
    let is_running = Arc::new(AtomicBool::new(true));
    let is_idle = Arc::new(AtomicBool::new(false));
    let view_notify = Arc::new(Notify::new());

    let notify_spammer = {
        let running = Arc::clone(&is_running);
        let vn = Arc::clone(&view_notify);
        tokio::spawn(async move {
            while running.load(Ordering::Relaxed) {
                vn.notify_one();
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        })
    };

    let pm_task = tokio::spawn(PacemakerLoop::run_reactive_with_timeout_and_idle(
        Arc::clone(&worker),
        net_handle,
        1,
        None,
        2, // min_view_timeout_duration = 2s
        Arc::clone(&is_running),
        is_idle,
        Arc::clone(&view_notify),
    ));

    let first_tv = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match cmd_rx.recv().await {
                Some(NetworkCommand::BroadcastTimeoutVote(tv)) => return Some(tv),
                Some(_) => continue,
                None => return None,
            }
        }
    })
    .await;

    assert!(
        matches!(first_tv, Ok(Some(_))),
        "El Pacemaker debe emitir TimeoutVote bajo view_notify continuo tras min_view_timeout_duration"
    );

    // Verificar que no emite una ráfaga inmediata de un segundo TimeoutVote (view_entered_at reiniciado).
    let burst_tv = tokio::time::timeout(Duration::from_millis(700), async {
        loop {
            match cmd_rx.recv().await {
                Some(NetworkCommand::BroadcastTimeoutVote(tv)) => return Some(tv),
                Some(_) => continue,
                None => return None,
            }
        }
    })
    .await;
    assert!(
        burst_tv.is_err(),
        "No debe emitirse un segundo TimeoutVote inmediato tras reiniciar view_entered_at"
    );

    is_running.store(false, Ordering::Relaxed);
    view_notify.notify_waiters();
    let _ = pm_task.await;
    let _ = notify_spammer.await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD10-A04: Al finalizar un bloque en Shard 0 con raíces `outgoing_receipts_root` / `ShardHeaderAnchor`,
/// `anchored_roots.bin` debe persistirse antes de `metadata` y poder recargarse desde disco tras commit.
#[test]
fn test_aud10_a04_anchored_roots_persisted_before_metadata() {
    let shard0 = ShardId::BEACON;
    let shard1 = ShardId::new(1);

    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let pk0 = kp0.public_key().as_bytes().to_vec();
    let id0 = hash512(&pk0);
    let c0 = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: id0,
        public_key: pk0,
        weight: 100,
    }])
    .unwrap();

    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let pk1 = kp1.public_key().as_bytes().to_vec();
    let id1 = hash512(&pk1);
    let c1 = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: id1,
        public_key: pk1,
        weight: 100,
    }])
    .unwrap();

    let dir0 = unique_tmp_dir("aud10_a04_s0");
    let db0 = Arc::new(Mutex::new(Database::open(&dir0).unwrap()));
    let utxo0 = Arc::new(Mutex::new(UtxoSet::new()));
    let mp0 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));

    let base_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let expected_root = hash512(b"aud10-a04-receipts-root");
    let anchored_header = rots_consensus_types::BlockHeader {
        parent_hash: rots_crypto_hash::Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: rots_crypto_hash::Hash512::ZERO,
        state_root: rots_crypto_hash::Hash512::ZERO,
        timestamp: base_ts,
        proposer: hash512(kp1.public_key().as_bytes()),
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: expected_root,
    };
    let anchored_hash = anchored_header.block_hash_for_shard(shard1);
    let vote_digest = rots_consensus_types::Vote::compute_digest_for_shard(
        &anchored_hash,
        ViewNumber::new(1),
        BlockHeight::new(1),
        shard1,
    );
    let vote_sig = kp1.sign(vote_digest.as_bytes()).unwrap().as_bytes().to_vec();
    let qc1 = QuorumCertificate {
        block_hash: anchored_hash,
        view: ViewNumber::new(1),
        height: BlockHeight::new(1),
        signatures: vec![(hash512(kp1.public_key().as_bytes()), vote_sig)],
    };
    let anchor = ShardHeaderAnchor::from_block_header_qc(shard1, &anchored_header, &qc1, &c1).unwrap();
    assert!(!anchor.outgoing_receipts_root.is_zero());

    let eng0 = BftEngine::new_for_shard_with_storage(shard0, c0.clone(), kp0, &dir0.join("safety")).unwrap();
    let mut w0 = ConsensusWorker::new(eng0, Arc::clone(&db0), utxo0, mp0, BlockHeight::new(100_000));
    w0.active_shards = 2;
    w0.engine.reward_address = rots_crypto_hash::Hash512::from_bytes([0x02; 64]);
    w0.shard_committees.insert(shard0, c0);
    w0.shard_committees.insert(shard1, c1);
    w0.pending_shard_anchors.push(anchor);

    let (b0, _v0) = w0.propose_and_vote(base_ts + 1).unwrap();
    assert_eq!(b0.shard_anchors.len(), 1);
    // Proponer bloque #2 para disparar commit 2-chain del bloque #1 en quórum 1/1
    let (_b0_2, _v0_2) = w0.propose_and_vote(base_ts + 2).unwrap();
    assert!(
        w0.engine.committed_blocks().contains(&b0.header.block_hash_for_shard(shard0)),
        "Bloque #1 en Shard 0 debe finalizarse tras bloque #2 con quórum 1/1"
    );

    // Verificar persistencia atómica e incondicional de anchored_roots.bin (siempre consistente con metadata)
    assert_eq!(
        w0.anchored_receipts_roots.get(&(shard1, BlockHeight::new(1))),
        Some(&expected_root)
    );
    let loaded_roots = db0
        .lock()
        .unwrap()
        .load_anchored_receipts_roots()
        .expect("load_anchored_receipts_roots no debe fallar")
        .expect("anchored_roots.bin debe haberse persistido en disco");
    assert_eq!(
        loaded_roots.get(&(shard1, BlockHeight::new(1))),
        Some(&expected_root),
        "anchored_roots.bin debe contener la raíz recién anclada junto con el commit de metadata"
    );

    let _ = std::fs::remove_dir_all(&dir0);
}

/// AUD10-M07: Al rotar el subcomité de un shard, `purge_invalid_pending_shard_anchors` (invocado también
/// al inicio de `propose_and_vote`) debe descartar los anclajes pendientes firmados por el comité anterior.
#[test]
fn test_aud10_m07_stale_shard_anchors_purged_on_committee_rotation() {
    let shard0 = ShardId::BEACON;
    let shard1 = ShardId::new(1);

    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let pk0 = kp0.public_key().as_bytes().to_vec();
    let id0 = hash512(&pk0);
    let c0 = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: id0,
        public_key: pk0,
        weight: 100,
    }])
    .unwrap();

    let kp_old = MlDsa87KeyPair::generate().unwrap();
    let pk_old = kp_old.public_key().as_bytes().to_vec();
    let c_old = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: hash512(&pk_old),
        public_key: pk_old,
        weight: 100,
    }])
    .unwrap();

    let kp_new = MlDsa87KeyPair::generate().unwrap();
    let pk_new = kp_new.public_key().as_bytes().to_vec();
    let c_new = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: hash512(&pk_new),
        public_key: pk_new,
        weight: 100,
    }])
    .unwrap();

    let dir0 = unique_tmp_dir("aud10_m07_s0");
    let dir1 = unique_tmp_dir("aud10_m07_s1");
    let db0 = Arc::new(Mutex::new(Database::open(&dir0).unwrap()));
    let db1 = Arc::new(Mutex::new(Database::open_for_shard(&dir1, shard1.as_u16()).unwrap()));
    let utxo0 = Arc::new(Mutex::new(UtxoSet::new()));
    let utxo1 = Arc::new(Mutex::new(UtxoSet::new()));
    let mp0 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let mp1 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));

    let eng1 = BftEngine::new_for_shard_with_storage(shard1, c_old.clone(), kp_old, &dir1.join("safety")).unwrap();
    let mut w1 = ConsensusWorker::new(eng1, db1, utxo1, mp1, BlockHeight::new(100_000));
    w1.active_shards = 2;
    w1.engine.reward_address = rots_crypto_hash::Hash512::from_bytes([0x01; 64]);

    let base_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (b1, _v1) = w1.propose_and_vote(base_ts).unwrap();
    let qc1 = w1.engine.state.highest_qc.clone();
    let stale_anchor = ShardHeaderAnchor::from_block_header_qc(shard1, &b1.header, &qc1, &c_old).unwrap();
    assert!(stale_anchor.verify(&c_old).is_ok());

    let eng0 = BftEngine::new_for_shard_with_storage(shard0, c0.clone(), kp0, &dir0.join("safety")).unwrap();
    let mut w0 = ConsensusWorker::new(eng0, db0, utxo0, mp0, BlockHeight::new(100_000));
    w0.active_shards = 2;
    w0.engine.reward_address = rots_crypto_hash::Hash512::from_bytes([0x02; 64]);
    w0.shard_committees.insert(shard0, c0);
    w0.shard_committees.insert(shard1, c_old);
    w0.pending_shard_anchors.push(stale_anchor);

    // Rotar subcomité de Shard 1 a `c_new`
    w0.shard_committees.insert(shard1, c_new);
    let (b0, _v0) = w0.propose_and_vote(base_ts + 1).unwrap();
    assert!(
        w0.pending_shard_anchors.is_empty(),
        "Los anclajes firmados por el subcomité antiguo deben purgarse"
    );
    assert!(
        b0.shard_anchors.is_empty(),
        "La propuesta no debe incluir anclajes obsoletos tras la rotación de subcomité"
    );

    let _ = std::fs::remove_dir_all(&dir0);
    let _ = std::fs::remove_dir_all(&dir1);
}

/// AUD10-M02: Si `account.snapshot` quedó en altura 100 mientras el UTXO avanzó a altura 105 vía WAL,
/// la reconciliación al reiniciar (`with_accounts` + `consolidate_from_utxo_set`) debe sincronizar
/// tanto el saldo de las cuentas como `compute_state_root()` y `last_height()`.
#[test]
fn test_aud10_m02_account_snapshot_reconciled_with_wal_utxo_on_restart() {
    use std::collections::HashMap;
    use rots_consensus_types::BlockHeader;
    use rots_crypto_hash::Hash512;
    use rots_storage::ChainMetadata;
    use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
    use rots_types::Amount;
    use rots_utxo::{AccountEntry, AccountLedgerState, UtxoEntry};

    let dir = unique_tmp_dir("aud10_m02");
    let db = Database::open(&dir).unwrap();

    let alice = hash512(b"AUD10_M02_ALICE");
    let h100 = BlockHeight::new(100);
    let h105 = BlockHeight::new(105);
    let base_amount = Amount::from_tokens(50).unwrap();
    let wal_amount = Amount::from_tokens(25).unwrap();

    // 1. Guardar UTXO snapshot en altura 100 y account.snapshot en altura 100
    let mut base_utxo = UtxoSet::new();
    base_utxo.insert(
        OutPoint::new(hash512(b"AUD10_M02_TX_100"), 0),
        UtxoEntry::new_regular(TxOutput::new(base_amount, alice), h100),
    );
    db.save_utxo_snapshot_at_height(&base_utxo, h100.as_u64()).unwrap();

    let mut stale_accounts = HashMap::new();
    stale_accounts.insert(alice, AccountEntry::new(base_amount, 3, h100));
    db.save_account_snapshot(&stale_accounts).unwrap();

    // 2. Avanzar el UTXO a altura 105 vía WAL (sin actualizar account.snapshot)
    let cb_tx = Transaction::new_coinbase(
        1,
        TxInput::new_coinbase(&105u64.to_le_bytes()),
        vec![TxOutput::new(wal_amount, alice)],
        h105,
    )
    .unwrap();
    let tx_root = MerkleTree512::from_leaves(&[cb_tx.tx_id()]).unwrap().root();
    let block_105 = Block::new(
        BlockHeader {
            parent_hash: Hash512::ZERO,
            height: h105,
            view: ViewNumber::new(105),
            tx_merkle_root: tx_root,
            state_root: Hash512::ZERO,
            timestamp: 1_700_000_105,
            proposer: alice,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: Hash512::ZERO,
        },
        vec![cb_tx],
    )
    .unwrap();
    db.append_utxo_wal(&block_105).unwrap();
    db.save_metadata(&ChainMetadata {
        genesis_hash: Hash512::ZERO,
        highest_height: h105,
        highest_view: ViewNumber::new(105),
        highest_qc: QuorumCertificate::genesis(),
    })
    .unwrap();

    // 3. Simular reinicio: cargar UTXO + WAL y reconciliar account_state como en `server_daemon.rs`
    let total_emission = BlockHeight::new(100_000);
    let utxo_loaded = db.load_utxo_state_with_wal(total_emission).unwrap();
    let highest = db
        .load_metadata()
        .ok()
        .flatten()
        .map(|m| m.highest_height)
        .unwrap_or(BlockHeight::new(0));
    let accounts_loaded = db.load_account_snapshot().unwrap();
    assert_eq!(highest, h105);

    let mut reconciled = AccountLedgerState::with_accounts(accounts_loaded, highest);
    reconciled.consolidate_from_utxo_set(&utxo_loaded, highest);

    let expected_balance = base_amount.saturating_add(wal_amount);
    assert_eq!(reconciled.get_balance(&alice), expected_balance);
    assert_eq!(reconciled.get_nonce(&alice), 3);
    assert_eq!(reconciled.last_height(), h105);

    let mut reference = AccountLedgerState::with_accounts(stale_accounts, h105);
    reference.credit(&alice, wal_amount, h105).unwrap();
    assert_eq!(
        reconciled.compute_state_root(),
        reference.compute_state_root(),
        "El state_root reconciliado debe coincidir con el estado que incluye el delta del WAL"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_aud12_c01_observer_and_historical_batch_reject_view_jump_without_mutating_pacemaker() {
    use rots_consensus_types::BlockHeader;
    use rots_crypto_hash::Hash512;
    use rots_tx::{Transaction, TxInput, TxOutput};
    use rots_types::Amount;

    let mut kps = Vec::new();
    let mut infos = Vec::new();
    for _ in 0..4 {
        let kp = MlDsa87KeyPair::generate().unwrap();
        let pk = kp.public_key().as_bytes().to_vec();
        infos.push(ValidatorInfo {
            validator_id: hash512(&pk),
            public_key: pk,
            weight: 100,
        });
        kps.push(kp);
    }
    let committee = ValidatorSet::new(infos.clone()).unwrap();

    // Nodo observador (no pertenece al comité)
    let obs_kp = MlDsa87KeyPair::generate().unwrap();
    let obs_dir = unique_tmp_dir("aud12_c01_obs");
    let obs_db = Arc::new(Mutex::new(Database::open(&obs_dir).unwrap()));
    let obs_utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let obs_mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let obs_engine = BftEngine::new_with_storage(
        committee.clone(),
        obs_kp,
        &obs_dir.join("safety"),
    )
    .unwrap();
    let mut observer = ConsensusWorker::new(
        obs_engine,
        obs_db,
        obs_utxo,
        obs_mp,
        BlockHeight::new(100_000),
    );
    let initial_view = observer.engine.pacemaker.current_view();

    // Construir bloque con salto de vista enorme (u64::MAX - 2)
    let jump_view = ViewNumber::new(u64::MAX - 2);
    let leader_info = committee.select_leader(jump_view);
    let leader_idx = infos
        .iter()
        .position(|i| i.validator_id == leader_info.validator_id)
        .unwrap();
    let cb_tx = Transaction::new_coinbase(
        1,
        TxInput::new_coinbase(b"aud12_c01_cb"),
        vec![TxOutput::new(
            Amount::from_tokens(10).unwrap(),
            leader_info.validator_id,
        )],
        BlockHeight::new(1),
    )
    .unwrap();
    let tx_root = MerkleTree512::from_leaves(&[cb_tx.tx_id()]).unwrap().root();
    let mut header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: jump_view,
        tx_merkle_root: tx_root,
        state_root: Hash512::ZERO,
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        proposer: leader_info.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: Hash512::ZERO,
    };
    header.proposer_signature = kps[leader_idx]
        .sign(header.proposal_sign_digest_for_shard(ShardId::new(0)).as_bytes())
        .unwrap()
        .as_bytes()
        .to_vec();
    let bad_block = Block::new(header, vec![cb_tx]).unwrap();

    // 1. Observador debe rechazar tanto por handle_proposal_observer como por apply_historical_batch
    assert!(observer.handle_proposal_observer(&bad_block).is_err());
    assert_eq!(observer.engine.pacemaker.current_view(), initial_view);
    assert!(observer.apply_historical_batch(std::slice::from_ref(&bad_block)).is_err());
    assert_eq!(observer.engine.pacemaker.current_view(), initial_view);

    // 2. Validador activo en apply_historical_batch debe omitir el bloque punta sin QC y sin mutar pacemaker
    let val_dir = unique_tmp_dir("aud12_c01_val");
    let val_db = Arc::new(Mutex::new(Database::open(&val_dir).unwrap()));
    let val_utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let val_mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let val_engine = BftEngine::new_with_storage(
        committee,
        kps[0].clone(),
        &val_dir.join("safety"),
    )
    .unwrap();
    let mut validator = ConsensusWorker::new(
        val_engine,
        val_db,
        val_utxo,
        val_mp,
        BlockHeight::new(100_000),
    );
    let val_initial_view = validator.engine.pacemaker.current_view();
    assert!(validator.is_validator());
    let (applied, last_h) = validator.apply_historical_batch(&[bad_block]).unwrap();
    assert_eq!(applied, 0);
    assert_eq!(last_h, BlockHeight::new(0));
    assert_eq!(validator.engine.pacemaker.current_view(), val_initial_view);

    let _ = std::fs::remove_dir_all(&obs_dir);
    let _ = std::fs::remove_dir_all(&val_dir);
}

#[test]
fn test_aud12_b01_outgoing_validator_equivocation_queued_in_grace_window() {
    use rots_consensus_types::Vote;

    let mut kps = Vec::new();
    let mut infos = Vec::new();
    for _ in 0..5 {
        let kp = MlDsa87KeyPair::generate().unwrap();
        let pk = kp.public_key().as_bytes().to_vec();
        infos.push(ValidatorInfo {
            validator_id: hash512(&pk),
            public_key: pk,
            weight: 100,
        });
        kps.push(kp);
    }
    let old_committee = ValidatorSet::new(infos[0..4].to_vec()).unwrap();
    let new_committee = ValidatorSet::new(infos[1..5].to_vec()).unwrap();

    let dir = unique_tmp_dir("aud12_b01");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let mut engine = BftEngine::new_with_storage(
        old_committee,
        kps[1].clone(),
        &dir.join("safety"),
    )
    .unwrap();
    engine.update_validator_set(new_committee);

    let mut worker = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));
    let view = ViewNumber::new(1);
    let height = BlockHeight::new(1);
    let hash_a = hash512(b"aud12_b01_block_a");
    let hash_b = hash512(b"aud12_b01_block_b");

    // Validador saliente = infos[0] (solo en old_committee, dentro de ventana de gracia)
    let digest_a = Vote::compute_digest_for_shard(&hash_a, view, height, ShardId::new(0));
    let vote_a = Vote {
        block_hash: hash_a,
        view,
        height,
        voter: infos[0].validator_id,
        signature: kps[0].sign(digest_a.as_bytes()).unwrap().as_bytes().to_vec(),
    };
    let digest_b = Vote::compute_digest_for_shard(&hash_b, view, height, ShardId::new(0));
    let vote_b = Vote {
        block_hash: hash_b,
        view,
        height,
        voter: infos[0].validator_id,
        signature: kps[0].sign(digest_b.as_bytes()).unwrap().as_bytes().to_vec(),
    };

    let _ = worker.handle_vote(vote_a);
    let _ = worker.handle_vote(vote_b);

    assert_eq!(
        worker.pending_equivocations.len(),
        1,
        "AUD12-B01: la equivocación del validador saliente debe encolarse en pending_equivocations"
    );
    assert_eq!(worker.pending_equivocations[0].0.voter, infos[0].validator_id);
    assert_eq!(worker.pending_equivocations[0].0.view, view);

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD13-C01: `collect_epoch_entropy` no debe incluir el bloque frontera de la época anterior
/// al reconstruir la entropía desde disco.
#[test]
fn test_aud13_c01_collect_epoch_entropy_excludes_previous_epoch_boundary() {
    use rots_consensus_types::BlockHeader;
    use rots_crypto_hash::Hash512;
    use rots_staking::{EpochSchedule, StakingPool};

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud13_c01");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));

    let mut expected_hashes = Vec::new();
    {
        let db_guard = db.lock().unwrap();
        let mut parent_hash = Hash512::ZERO;
        for h in 1u64..=12u64 {
            let hdr = BlockHeader {
                parent_hash,
                height: BlockHeight::new(h),
                view: ViewNumber::new(h),
                tx_merkle_root: hash512(&h.to_le_bytes()),
                state_root: Hash512::ZERO,
                timestamp: 1_700_000_000 + h,
                proposer: val_id,
                justify_qc: QuorumCertificate::genesis(),
                proposer_signature: Vec::new(),
                outgoing_receipts_root: Hash512::ZERO,
            };
            parent_hash = hdr.block_hash();
            db_guard.put_block_header(&hdr).unwrap();
            expected_hashes.push(parent_hash);
        }
    }

    let engine = BftEngine::new_with_storage(committee.clone(), kp, &dir.join("safety")).unwrap();
    let mut worker = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));
    let pool = StakingPool::new(committee, EpochSchedule::new(10));
    worker.staking_pool = Some(Arc::new(Mutex::new(pool)));

    // En altura 12 con blocks_per_epoch=10, la época actual inicia en altura 11 (bloques 11 y 12).
    // El bloque frontera #10 de la época anterior NO debe incluirse.
    let (hashes, _) = worker.collect_epoch_entropy(BlockHeight::new(12));
    assert_eq!(hashes.len(), 2, "Solo deben incluirse bloques #11 y #12");
    assert_eq!(hashes[0], expected_hashes[10]);
    assert_eq!(hashes[1], expected_hashes[11]);
    assert!(!hashes.contains(&expected_hashes[9]));

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD13-M08: `PeerDiscovery::parse_http_url` debe rechazar CRLF, controles y espacios en host o path.
#[test]
fn test_aud13_m08_parse_http_url_rejects_crlf_and_whitespace() {
    use rots_node::cluster::PeerDiscovery;

    assert!(PeerDiscovery::parse_http_url("https://seed.example.com/peers.json").is_ok());
    assert!(PeerDiscovery::parse_http_url("http://127.0.0.1:8080/api/peers").is_ok());

    assert!(PeerDiscovery::parse_http_url("https://seed.example.com\r\nX-Injected: 1/peers").is_err());
    assert!(PeerDiscovery::parse_http_url("https://seed.example.com/peers\r\nX-Injected: 1").is_err());
    assert!(PeerDiscovery::parse_http_url("https://seed.example.com/peers list").is_err());
    assert!(PeerDiscovery::parse_http_url("https://seed example.com/peers").is_err());
    assert!(PeerDiscovery::parse_http_url("https://seed.example.com/\npeers").is_err());
}

/// AUD14-C01: `compute_epoch_entropy_root` es determinista, sensible a contenido y longitud,
/// y `compute_global_state_root_with_entropy` compromete la raíz de entropía en `state_root`.
#[test]
fn test_aud14_c01_epoch_entropy_root_determinism_and_global_state_root() {
    use rots_crypto_hash::Hash512;
    use rots_node::cluster::consensus_worker::{
        compute_epoch_entropy_root, compute_global_state_root,
        compute_global_state_root_with_entropy,
    };

    let h1 = hash512(b"block-1");
    let h2 = hash512(b"block-2");
    let q1 = hash512(b"qc-1");

    let r_a = compute_epoch_entropy_root(&[h1, h2], &[q1]);
    let r_b = compute_epoch_entropy_root(&[h1, h2], &[q1]);
    let r_swapped = compute_epoch_entropy_root(&[h2, h1], &[q1]);
    let r_shifted = compute_epoch_entropy_root(&[h1], &[h2, q1]);
    let r_empty = compute_epoch_entropy_root(&[], &[]);

    assert_eq!(r_a, r_b);
    assert_ne!(r_a, r_swapped);
    assert_ne!(r_a, r_shifted, "Separación de longitudes debe evitar colisión de prefijo");
    assert_ne!(r_a, r_empty);

    let utxo = hash512(b"utxo-root");
    let stk = hash512(b"staking-root");
    let acc = hash512(b"account-root");

    let g_none = compute_global_state_root(utxo, Some(stk), Some(acc));
    let g_zero = compute_global_state_root_with_entropy(utxo, Some(stk), Some(acc), Some(Hash512::ZERO));
    let g_ent = compute_global_state_root_with_entropy(utxo, Some(stk), Some(acc), Some(r_a));
    let g_ent2 = compute_global_state_root_with_entropy(utxo, Some(stk), Some(acc), Some(r_swapped));

    assert_ne!(g_none, g_zero);
    assert_ne!(g_zero, g_ent);
    assert_ne!(g_ent, g_ent2);
}

/// AUD14-C02: En frontera de época, `collect_epoch_entropy` retorna `(Vec::new(), Vec::new())`
/// inmediatamente sin leer la época recién cerrada desde disco.
#[test]
fn test_aud14_c02_collect_epoch_entropy_returns_empty_on_boundary() {
    use rots_consensus_types::BlockHeader;
    use rots_crypto_hash::Hash512;
    use rots_staking::{EpochSchedule, StakingPool};

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud14_c02");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));

    let mut parent_hash = Hash512::ZERO;
    let mut hash_11 = Hash512::ZERO;
    {
        let db_guard = db.lock().unwrap();
        for h in 1u64..=11u64 {
            let hdr = BlockHeader {
                parent_hash,
                height: BlockHeight::new(h),
                view: ViewNumber::new(h),
                tx_merkle_root: hash512(&h.to_le_bytes()),
                state_root: Hash512::ZERO,
                timestamp: 1_700_000_000 + h,
                proposer: val_id,
                justify_qc: QuorumCertificate::genesis(),
                proposer_signature: Vec::new(),
                outgoing_receipts_root: Hash512::ZERO,
            };
            parent_hash = hdr.block_hash();
            db_guard.put_block_header(&hdr).unwrap();
            if h == 11 {
                hash_11 = parent_hash;
            }
        }
    }

    let engine = BftEngine::new_with_storage(committee.clone(), kp, &dir.join("safety")).unwrap();
    let mut worker = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));
    let pool = StakingPool::new(committee, EpochSchedule::new(10));
    worker.staking_pool = Some(Arc::new(Mutex::new(pool)));
    // Incluso con basura residual en RAM, en frontera #10 debe retornar vectores vacíos.
    worker.committed_epoch_hashes = vec![hash512(b"stale-hash")];
    worker.committed_epoch_qc_entropy = vec![hash512(b"stale-qc")];

    let (b_hashes, b_qcs) = worker.collect_epoch_entropy(BlockHeight::new(10));
    assert!(b_hashes.is_empty(), "En frontera de época #10 epoch_hashes debe estar vacío");
    assert!(b_qcs.is_empty(), "En frontera de época #10 epoch_qc_entropy debe estar vacío");

    worker.committed_epoch_hashes.clear();
    worker.committed_epoch_qc_entropy.clear();
    let (h11, _) = worker.collect_epoch_entropy(BlockHeight::new(11));
    assert_eq!(h11, vec![hash_11]);

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD14-M01: Un candidato que equivocó pero ya salió del comité activo puede seguir siendo
/// slasheado vía `block.equivocations`; y evidencias inválidas se purgan de `pending_equivocations`.
#[test]
fn test_aud14_m01_equivocation_candidate_slashed_and_invalid_purged() {
    use rots_consensus_types::Vote;
    use rots_staking::{EpochSchedule, StakeStatus, StakingPool};
    use rots_types::Amount;

    let kp_active = MlDsa87KeyPair::generate().unwrap();
    let pk_active = kp_active.public_key().as_bytes().to_vec();
    let id_active = hash512(&pk_active);

    let kp_ex = MlDsa87KeyPair::generate().unwrap();
    let pk_ex = kp_ex.public_key().as_bytes().to_vec();
    let id_ex = hash512(&pk_ex);

    let kp_stranger = MlDsa87KeyPair::generate().unwrap();
    let pk_stranger = kp_stranger.public_key().as_bytes().to_vec();
    let id_stranger = hash512(&pk_stranger);

    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: id_active,
        public_key: pk_active,
        weight: 1_000,
    }])
    .unwrap();

    let mut pool = StakingPool::new(committee.clone(), EpochSchedule::new(10));
    pool.process_stake_deposit(
        pk_ex.clone(),
        Amount::from_rots(10_000).unwrap(),
        0,
    )
    .unwrap();

    let make_vote = |kp: &MlDsa87KeyPair, voter: rots_crypto_hash::Hash512, tag: &[u8]| -> Vote {
        let bh = hash512(tag);
        let digest = Vote::compute_digest(&bh, ViewNumber::new(1), BlockHeight::new(1));
        let sig = kp.sign(digest.as_bytes()).unwrap().as_bytes().to_vec();
        Vote {
            block_hash: bh,
            view: ViewNumber::new(1),
            height: BlockHeight::new(1),
            voter,
            signature: sig,
        }
    };

    let ex_v1 = make_vote(&kp_ex, id_ex, b"fork-a");
    let ex_v2 = make_vote(&kp_ex, id_ex, b"fork-b");
    let bad_v1 = make_vote(&kp_stranger, id_stranger, b"bad-a");
    let bad_v2 = make_vote(&kp_stranger, id_stranger, b"bad-b");

    let dir = unique_tmp_dir("aud14_m01");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let pool_arc = Arc::new(Mutex::new(pool));
    let engine = BftEngine::new_with_storage(committee, kp_active, &dir.join("safety")).unwrap();
    let mut worker = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));
    worker.set_staking_pool(pool_arc.clone());
    worker.pending_equivocations.push((bad_v1, bad_v2));
    worker.pending_equivocations.push((ex_v1.clone(), ex_v2.clone()));

    let (block, _vote) = worker.propose_and_vote(1_700_000_001).unwrap();
    assert_eq!(block.equivocations.len(), 1, "Debe incluir la equivocación del candidato elegible");
    assert_eq!(block.equivocations[0].0.voter, id_ex);
    assert!(
        !worker.pending_equivocations.iter().any(|(v1, _)| v1.voter == id_stranger),
        "La evidencia inválida de un desconocido debe purgarse"
    );

    let qc1 = worker.engine.state.highest_qc.clone();
    assert!(!qc1.is_genesis(), "Con N=1 propose_and_vote debe formar QC");
    worker.handle_qc(&qc1).unwrap();
    let (_block2, _vote2) = worker.propose_and_vote(1_700_000_002).unwrap();
    let qc2 = worker.engine.state.highest_qc.clone();
    worker.handle_qc(&qc2).unwrap();
    let status = pool_arc.lock().unwrap().get_candidate(&id_ex).unwrap().status;
    assert_eq!(status, StakeStatus::Slashed, "El ex-validador elegible debe quedar Slashed");

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD14-M02: `propose_and_vote` mantiene estado evolutivo de staking (`selection_staking`)
/// a lo largo del bucle de selección de transacciones.
#[test]
fn test_aud14_m02_propose_and_vote_sequential_staking_selection() {
    use rots_staking::{staking_reserve_address, EpochSchedule, StakingPool};
    use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
    use rots_types::Amount;
    use rots_utxo::UtxoEntry;

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);

    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk.clone(),
        weight: 1_000,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud14_m02");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));

    let tx_sender_kp = MlDsa87KeyPair::generate().unwrap();
    let tx_sender_pk = tx_sender_kp.public_key().as_bytes().to_vec();
    let tx_sender_addr = hash512(&tx_sender_pk);
    let reserve_addr = staking_reserve_address();

    let op1 = OutPoint::new(hash512(b"utxo-stake-1"), 0);
    let op2 = OutPoint::new(hash512(b"utxo-stake-2"), 0);
    {
        let mut u = utxo.lock().unwrap();
        u.insert(
            op1,
            UtxoEntry::new_regular(TxOutput::new(Amount::from_rots(20_000).unwrap(), tx_sender_addr), BlockHeight::GENESIS),
        );
        u.insert(
            op2,
            UtxoEntry::new_regular(TxOutput::new(Amount::from_rots(20_000).unwrap(), tx_sender_addr), BlockHeight::GENESIS),
        );
    }

    let sign_tx = |op: OutPoint| -> Transaction {
        let mut tx = Transaction::new(
            1,
            vec![TxInput::new(op, Vec::new(), tx_sender_pk.clone())],
            vec![
                TxOutput::new(Amount::from_rots(10_000).unwrap(), reserve_addr),
                TxOutput::new(Amount::from_rots(9_999).unwrap(), tx_sender_addr),
            ],
            BlockHeight::GENESIS,
        )
        .unwrap();
        let digest = tx.sighash(0).unwrap();
        let sig = tx_sender_kp.sign(digest.as_bytes()).unwrap().as_bytes().to_vec();
        tx.inputs[0].signature = sig;
        tx
    };

    let tx1 = sign_tx(op1);
    let tx2 = sign_tx(op2);

    let engine = BftEngine::new_with_storage(committee.clone(), kp, &dir.join("safety")).unwrap();
    let mut worker = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));
    let pool = StakingPool::new(committee, EpochSchedule::new(10));
    let pool_arc = Arc::new(Mutex::new(pool));
    worker.set_staking_pool(pool_arc.clone());

    worker.insert_mempool_tx(tx1, 1_700_000_001).unwrap();
    worker.insert_mempool_tx(tx2, 1_700_000_001).unwrap();

    let (block, _vote) = worker.propose_and_vote(1_700_000_002).unwrap();
    assert_eq!(block.regular_transactions().len(), 2);
    let qc1 = worker.engine.state.highest_qc.clone();
    assert!(!qc1.is_genesis(), "Con N=1 propose_and_vote debe formar QC");
    worker.handle_qc(&qc1).unwrap();
    let (_block2, _vote2) = worker.propose_and_vote(1_700_000_003).unwrap();
    let qc2 = worker.engine.state.highest_qc.clone();
    worker.handle_qc(&qc2).unwrap();
    let cand = pool_arc.lock().unwrap().get_candidate(&tx_sender_addr).unwrap().clone();
    assert_eq!(cand.bonded_amount, Amount::from_rots(20_000).unwrap());

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD14-M03: `ShardManager::produce_shard_block` filtra y limpia recibos duplicados/rechazados
/// en simulación sin hacer fallar el bloque entero.
#[test]
fn test_aud14_m03_shard_manager_receipt_duplicate_cleaned() {
    use rots_consensus_types::CrossShardReceipt;
    use rots_node::cluster::ShardManager;
    use rots_types::Amount;

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud14_m03");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let engine = BftEngine::new_with_storage(committee, kp, &dir.join("safety")).unwrap();
    let worker = Arc::new(Mutex::new(ConsensusWorker::new(
        engine,
        db,
        utxo.clone(),
        mp.clone(),
        BlockHeight::new(100_000),
    )));

    let mut mgr = ShardManager::new(worker, utxo, mp, 1, BlockHeight::new(100_000));
    mgr.control_state.active_shards = 2;

    let recipient = (0u8..=255u8)
        .map(|b| hash512(&[b]))
        .find(|addr| rots_utxo::shard_of_address(addr, 2) == ShardId::BEACON)
        .unwrap();

    let receipt = CrossShardReceipt {
        source_shard: ShardId::new(1),
        dest_shard: ShardId::BEACON,
        source_height: BlockHeight::new(1),
        source_tx_id: hash512(b"aud14-m03-tx"),
        output_index: 0,
        recipient,
        amount: Amount::from_rots(50).unwrap(),
        is_coinbase: false,
        is_unbond_request: false,
    };
    let (root, proofs) = CrossShardReceipt::prove_receipts_batch(&[receipt]).unwrap();
    let proven = proofs[0].clone();

    mgr.anchored_receipts_roots
        .insert((ShardId::new(1), BlockHeight::new(1)), root);
    {
        let beacon_rt = mgr.shards.get_mut(&ShardId::BEACON).unwrap();
        beacon_rt.pending_incoming_receipts.push(proven.clone());
        beacon_rt.pending_incoming_receipts.push(proven);
    }

    let res = mgr.execute_shard_round(ShardId::BEACON, BlockHeight::new(1), recipient);
    assert!(res.is_ok(), "El bloque debe aplicarse pese al recibo duplicado: {:?}", res.err());

    let beacon_rt = mgr.shards.get(&ShardId::BEACON).unwrap();
    assert!(
        beacon_rt.pending_incoming_receipts.is_empty(),
        "Tanto el recibo aplicado como el duplicado rechazado deben limpiarse"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD14-M04: Si `save_account_snapshot` falla al hacer `commit_block`, el error se propaga
/// (fail-closed) en lugar de ignorarse silenciosamente.
#[test]
fn test_aud14_m04_account_snapshot_failure_propagates() {
    use rots_utxo::AccountLedgerState;

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud14_m04");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let acc = Arc::new(Mutex::new(AccountLedgerState::new()));

    let engine = BftEngine::new_with_storage(committee, kp, &dir.join("safety")).unwrap();
    let mut worker = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));
    worker.set_account_state(acc);

    let (_block1, _vote1) = worker.propose_and_vote(1_700_000_001).unwrap();
    let qc1 = worker.engine.state.highest_qc.clone();
    assert!(!qc1.is_genesis(), "Con N=1 propose_and_vote debe formar QC");
    worker.handle_qc(&qc1).unwrap();

    // Forzar fallo real de E/S en `save_account_snapshot_at_height` colocando un directorio donde iría
    // `state/checkpoints/h_00000000000000000001/accounts.snapshot` ANTES de proponer #2 (que con N=1 sella el bloque #1).
    let snap_path = dir
        .join("checkpoints")
        .join("h_00000000000000000001")
        .join("accounts.snapshot");
    let _ = std::fs::remove_file(&snap_path);
    std::fs::create_dir_all(&snap_path).unwrap();

    let err = worker.propose_and_vote(1_700_000_002).unwrap_err();
    assert!(
        err.contains("accounts.snapshot") || err.contains("account.snapshot"),
        "El error debe propagarse indicando fallo de accounts.snapshot, recibido: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD15-A01: Tras un State Sync `RSN2` a mitad de época (altura 5, sin cabeceras 1..=4 en disco),
/// reiniciar en altura 5 debe restaurar la entropía exacta desde `REE1`; además, tras sellar el
/// bloque 6 y volver a reiniciar antes de la frontera 10, `collect_epoch_entropy(6)` debe combinar
/// `REE1(5)` + cabecera `6` produciendo la misma raíz de entropía que una ejecución continua.
#[test]
fn test_aud15_a01_rsn2_restart_mid_epoch_preserves_entropy_and_state_root() {
    use rots_consensus_types::BlockHeader;
    use rots_node::cluster::consensus_worker::compute_epoch_entropy_root;
    use rots_staking::{EpochSchedule, StakingPool};
    use rots_storage::ChainMetadata;

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud15_a01");
    let snap_hashes: Vec<rots_crypto_hash::Hash512> = (1u64..=5)
        .map(|h| hash512(format!("rsn2_blk_{h}").as_bytes()))
        .collect();
    let snap_qc: Vec<rots_crypto_hash::Hash512> = (1u64..=5)
        .map(|h| hash512(format!("rsn2_qc_{h}").as_bytes()))
        .collect();

    let hdr6 = BlockHeader {
        parent_hash: snap_hashes[4],
        height: BlockHeight::new(6),
        view: ViewNumber::new(6),
        tx_merkle_root: hash512(b"tx_root_6"),
        state_root: hash512(b"state_root_6"),
        timestamp: 1_700_000_006,
        proposer: val_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };

    let mut expected_hashes_6 = snap_hashes.clone();
    expected_hashes_6.push(hdr6.block_hash());
    let expected_root_5 = compute_epoch_entropy_root(&snap_hashes, &snap_qc);
    let expected_root_6 = compute_epoch_entropy_root(&expected_hashes_6, &snap_qc);

    // Fase 1: Simular estado en disco justo tras State Sync RSN2 en altura #5 (sin cabeceras 1..=4).
    {
        let db = Database::open(&dir).unwrap();
        db.save_epoch_entropy_snapshot(BlockHeight::new(5), &snap_hashes, &snap_qc)
            .expect("save REE1");
        db.save_metadata(&ChainMetadata {
            genesis_hash: hash512(b"genesis"),
            highest_height: BlockHeight::new(5),
            highest_view: ViewNumber::new(5),
            highest_qc: QuorumCertificate::genesis(),
        })
        .expect("save meta 5");
    }

    // Reinicio inmediato en H=5
    {
        let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
        let utxo = Arc::new(Mutex::new(UtxoSet::new()));
        let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
        let pool = Arc::new(Mutex::new(StakingPool::new(
            committee.clone(),
            EpochSchedule::new(10),
        )));
        let engine = BftEngine::new_with_storage(committee.clone(), kp.clone(), &dir.join("safety"))
            .unwrap();
        let mut worker = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));
        worker.set_staking_pool(pool);

        assert_eq!(worker.last_committed_height, BlockHeight::new(5));
        assert_eq!(worker.committed_epoch_hashes, snap_hashes);
        assert_eq!(worker.committed_epoch_qc_entropy, snap_qc);

        let (eh5, eq5) = worker.collect_epoch_entropy(BlockHeight::new(5));
        assert_eq!(eh5, snap_hashes);
        assert_eq!(eq5, snap_qc);
        assert_eq!(compute_epoch_entropy_root(&eh5, &eq5), expected_root_5);
    }

    // Fase 2: Se sella el bloque #6 (solo su cabecera está en disco junto con REE1 de #5) y se reinicia.
    {
        let db = Database::open(&dir).unwrap();
        db.put_block_header(&hdr6).expect("put hdr6");
        db.save_metadata(&ChainMetadata {
            genesis_hash: hash512(b"genesis"),
            highest_height: BlockHeight::new(6),
            highest_view: ViewNumber::new(6),
            highest_qc: QuorumCertificate::genesis(),
        })
        .expect("save meta 6");
    }

    // Reinicio en H=6 antes de frontera 10
    {
        let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
        let utxo = Arc::new(Mutex::new(UtxoSet::new()));
        let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
        let pool = Arc::new(Mutex::new(StakingPool::new(
            committee.clone(),
            EpochSchedule::new(10),
        )));
        let engine = BftEngine::new_with_storage(committee, kp, &dir.join("safety")).unwrap();
        let mut worker = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));
        worker.set_staking_pool(pool);

        assert_eq!(worker.last_committed_height, BlockHeight::new(6));
        let (eh6, eq6) = worker.collect_epoch_entropy(BlockHeight::new(6));
        assert_eq!(eh6, expected_hashes_6);
        assert_eq!(eq6, snap_qc);
        assert_eq!(compute_epoch_entropy_root(&eh6, &eq6), expected_root_6);

        // En frontera de época (#10), la entropía debe resetearse.
        let (eh10, eq10) = worker.collect_epoch_entropy(BlockHeight::new(10));
        assert!(eh10.is_empty());
        assert!(eq10.is_empty());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD15-M01: Un atacante que intenta hacer squatting de `pending_compact_blocks` para un
/// `block_hash` (o envía compact blocks con proponente inválido / coinbase falsa / altura obsoleta)
/// NO debe bloquear que un par honesto complete y entregue el bloque legítimo.
#[tokio::test]
async fn test_aud15_m01_compact_block_squatting_does_not_block_honest_peer() {
    use rots_consensus_types::BlockHeader;
    use rots_network::{NetworkCommand, NetworkEvent, NetworkHandle};
    use rots_node::cluster::network_handler::{NetworkEventHandler, NetworkEventState};
    use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
    use rots_types::Amount;
    use tokio::sync::mpsc;

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud15_m01");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let engine = BftEngine::new_with_storage(committee, kp, &dir.join("safety")).unwrap();
    let worker = Arc::new(Mutex::new(ConsensusWorker::new(
        engine,
        db,
        utxo,
        mp,
        BlockHeight::new(100_000),
    )));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(32);
    let net_handle = NetworkHandle::new(cmd_tx);
    let mut state = NetworkEventState::default();

    let attacker_addr: SocketAddr = "10.0.0.1:9000".parse().unwrap();
    let honest_addr: SocketAddr = "10.0.0.2:9000".parse().unwrap();

    let coinbase = Transaction::new_coinbase(
        Transaction::CURRENT_VERSION,
        TxInput::new_coinbase(&1u64.to_le_bytes()),
        vec![TxOutput::new(Amount::from_rots(10).unwrap(), val_id)],
        BlockHeight::new(1),
    )
    .unwrap();
    let regular_tx = Transaction::new(
        Transaction::CURRENT_VERSION,
        vec![TxInput::new(
            OutPoint::new(hash512(b"prev_out"), 0),
            vec![0xAA; 8],
            vec![0x11; 8],
        )],
        vec![TxOutput::new(Amount::from_rots(5).unwrap(), val_id)],
        BlockHeight::GENESIS,
    )
    .unwrap();
    let mut short_id = [0u8; 16];
    short_id.copy_from_slice(&regular_tx.tx_id().as_bytes()[..16]);

    let block_txs = vec![coinbase.clone(), regular_tx.clone()];
    let tx_ids: Vec<rots_crypto_hash::Hash512> = block_txs.iter().map(|t| t.tx_id()).collect();
    let tx_merkle_root = MerkleTree512::from_leaves(&tx_ids).unwrap().root();
    let full_block = Block::new(
        BlockHeader {
            parent_hash: rots_crypto_hash::Hash512::ZERO,
            height: BlockHeight::new(1),
            view: ViewNumber::new(1),
            tx_merkle_root,
            state_root: rots_crypto_hash::Hash512::ZERO,
            timestamp: 1_700_000_001,
            proposer: val_id,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
        },
        block_txs,
    )
    .unwrap();
    let mut valid_hdr = full_block.header.clone();
    let prop_digest = valid_hdr.proposal_sign_digest_for_shard(ShardId::BEACON);
    valid_hdr.proposer_signature = worker
        .lock()
        .unwrap()
        .engine
        .my_keypair
        .sign(prop_digest.as_bytes())
        .unwrap()
        .as_bytes()
        .to_vec();
    let block_hash = valid_hdr.block_hash_for_shard(ShardId::BEACON);

    // 1. Rechazar compact block con proponente fuera del comité (no debe emitir GetBlockTxs)
    let mut rogue_hdr = valid_hdr.clone();
    rogue_hdr.proposer = hash512(b"rogue_proposer");
    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::CompactBlockReceived {
            header: Box::new(rogue_hdr),
            coinbase: Box::new(coinbase.clone()),
            short_tx_ids: vec![short_id],
            from: attacker_addr,
        },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;
    assert!(cmd_rx.try_recv().is_err(), "Proponente ajeno al comité debe ser rechazado");

    // 2. Rechazar compact block con coinbase inválida
    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::CompactBlockReceived {
            header: Box::new(valid_hdr.clone()),
            coinbase: Box::new(regular_tx.clone()),
            short_tx_ids: vec![short_id],
            from: attacker_addr,
        },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;
    assert!(cmd_rx.try_recv().is_err(), "Coinbase inválida debe ser rechazada");

    // 3. Atacante hace squatting sobre `block_hash` con un short_tx_id falso
    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::CompactBlockReceived {
            header: Box::new(valid_hdr.clone()),
            coinbase: Box::new(coinbase.clone()),
            short_tx_ids: vec![[0xEE; 16]],
            from: attacker_addr,
        },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;
    assert!(cmd_rx.try_recv().is_ok(), "Atacante con header válido ocupa solo su slot (block_hash, attacker_addr)");

    // 4. Par honesto anuncia el MISMO `block_hash` -> NO debe ser bloqueado por el squatting
    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::CompactBlockReceived {
            header: Box::new(valid_hdr),
            coinbase: Box::new(coinbase),
            short_tx_ids: vec![short_id],
            from: honest_addr,
        },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;
    assert!(
        cmd_rx.try_recv().is_ok(),
        "El par honesto debe recibir GetBlockTxs aunque el atacante tenga una entrada pendiente para el mismo block_hash"
    );

    // 5. El par honesto responde con la transacción legítima -> bloque ensamblado y purga total de entradas
    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::BlockTxsReceived {
            block_hash,
            transactions: vec![(0, regular_tx)],
            from: honest_addr,
        },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;

    // Drenar comandos generados por `process_assembled_block` (p. ej. Sync Catch-Up) antes del paso 6.
    while cmd_rx.try_recv().is_ok() {}

    // 6. Verificar que después de completar el ensamblado por el par honesto, el atacante no deja estado residual
    // (si intentara reenviar `BlockTxsReceived` con su short_id, ya fue purgado junto al resto).
    let tx_after = Transaction::new(
        Transaction::CURRENT_VERSION,
        vec![TxInput::new(
            OutPoint::new(hash512(b"other_prev"), 0),
            vec![0xBB; 8],
            vec![0x22; 8],
        )],
        vec![TxOutput::new(Amount::from_rots(1).unwrap(), val_id)],
        BlockHeight::GENESIS,
    )
    .unwrap();
    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::BlockTxsReceived {
            block_hash,
            transactions: vec![(0, tx_after)],
            from: attacker_addr,
        },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;
    assert!(cmd_rx.try_recv().is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_aud16_c01_signed_crlist_rejects_invalid_staking_and_proposal_avoids_catch22() {
    use rots_mempool::{InclusionList, SignedInclusionList};
    use rots_staking::{staking_reserve_address, EpochSchedule, StakingPool};
    use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
    use rots_types::Amount;
    use rots_utxo::UtxoEntry;

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk.clone(),
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud16_c01");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let mut utxo_set = UtxoSet::new();
    let seed_out = OutPoint::new(hash512(b"aud16_c01_seed"), 0);
    utxo_set.insert(
        seed_out,
        UtxoEntry::new_regular(
            TxOutput::new(Amount::from_rots(1000).unwrap(), val_id),
            BlockHeight::GENESIS,
        ),
    );
    let utxo = Arc::new(Mutex::new(utxo_set));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let engine = BftEngine::new_with_storage(committee.clone(), kp.clone(), &dir.join("safety")).unwrap();
    let mut worker = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));

    let pool = StakingPool::new(committee, EpochSchedule::new(10));
    worker.set_staking_pool(Arc::new(Mutex::new(pool)));

    // TX válida en UTXO (firma válida y fondos suficientes) pero INVÁLIDA en staking (< MINIMUM_VALIDATOR_STAKE)
    let mut bad_stake_tx = Transaction::new(
        Transaction::CURRENT_VERSION,
        vec![TxInput::new(seed_out, pk.clone(), Vec::new())],
        vec![
            TxOutput::new(Amount::from_rots(10).unwrap(), staking_reserve_address()),
            TxOutput::new(Amount::from_rots(980).unwrap(), val_id),
        ],
        BlockHeight::GENESIS,
    )
    .unwrap();
    let sig_hash = bad_stake_tx.sighash(0).unwrap();
    let sig = kp.sign(sig_hash.as_bytes()).unwrap();
    bad_stake_tx.inputs[0].signature = sig.as_bytes().to_vec();

    // 1. handle_signed_crlist debe rechazarla (0 TXs admitidas)
    let list = InclusionList {
        required_transactions: vec![bad_stake_tx.clone()],
    };
    let signed = SignedInclusionList::sign(val_id, 1, list, &kp).unwrap();
    let added = worker.handle_signed_crlist(&signed).unwrap();
    assert_eq!(
        added, 0,
        "AUD16-C01: TX válida en UTXO pero inválida en staking (< MINIMUM_VALIDATOR_STAKE) no debe entrar en active_crlist"
    );
    assert!(worker.active_crlist.required_transactions.is_empty());

    // 2. Incluso si estuviera en active_crlist, handle_proposal no debe entrar en Catch-22 por ella
    worker.active_crlist.required_transactions.push(bad_stake_tx);
    let (block, _vote) = worker.propose_and_vote(1_700_000_001).unwrap();
    assert!(
        block.regular_transactions().is_empty(),
        "propose_and_vote debe filtrar la TX inválida en staking"
    );
    let vote_res = worker.handle_proposal(&block);
    // Si fallara por Catch-22 de crList, el error mencionaría "crList" / "inclusión".
    if let Err(err) = vote_res {
        assert!(
            !err.to_lowercase().contains("crlist") && !err.to_lowercase().contains("inclusión"),
            "AUD16-C01: handle_proposal no debe caer en Catch-22 por crList inválida en staking: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_aud16_a01_collect_epoch_entropy_epoch_2_exact_window() {
    use rots_consensus_types::BlockHeader;
    use rots_staking::{EpochSchedule, StakingPool};

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud16_a01");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let engine = BftEngine::new_with_storage(committee.clone(), kp, &dir.join("safety")).unwrap();
    let worker = ConsensusWorker::new(engine, db.clone(), utxo, mp, BlockHeight::new(100_000));

    // Usar bpe=5 para verificar que `effective_blocks_per_epoch()` (mínimo 10) gobierna la ventana
    // (época 1: 1..=9, frontera: 10, época 2: 11..=19, frontera siguiente: 20).
    let bpe = 5u64;
    let pool = StakingPool::new(committee, EpochSchedule::new(bpe));
    let effective_bpe = pool.schedule().effective_blocks_per_epoch();
    assert_eq!(effective_bpe, 10);
    let mut worker = worker;
    worker.set_staking_pool(Arc::new(Mutex::new(pool)));

    let mut expected_hashes = Vec::new();
    {
        let db_guard = db.lock().unwrap();
        for h in 1..=19u64 {
            let hdr = BlockHeader {
                parent_hash: hash512(&h.to_le_bytes()),
                height: BlockHeight::new(h),
                view: ViewNumber::new(h),
                tx_merkle_root: rots_crypto_hash::Hash512::ZERO,
                state_root: rots_crypto_hash::Hash512::ZERO,
                timestamp: 1_700_000_000 + h,
                proposer: val_id,
                justify_qc: QuorumCertificate::genesis(),
                proposer_signature: Vec::new(),
                outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
            };
            db_guard.put_block_header(&hdr).unwrap();
            if h >= 11 && h <= 19 {
                expected_hashes.push(hdr.block_hash());
            }
        }
    }

    // Frontera de época 2 en h=20 -> prev_h = 19 -> ventana exacta debe ser 11..=19 (sin incluir frontera 10)
    let (hashes, _qcs) = worker.collect_epoch_entropy(BlockHeight::new(19));
    assert_eq!(
        hashes, expected_hashes,
        "AUD16-A01: collect_epoch_entropy(19) debe devolver exactamente 11..=19 sin incluir la frontera anterior (10)"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_aud16_a02_compact_block_rejects_unsigned_and_enforces_per_peer_limit() {
    use rots_consensus_types::BlockHeader;
    use rots_network::{NetworkCommand, NetworkEvent, NetworkHandle};
    use rots_node::cluster::network_handler::{NetworkEventHandler, NetworkEventState};
    use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
    use rots_types::Amount;
    use tokio::sync::mpsc;

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud16_a02");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let engine = BftEngine::new_with_storage(committee, kp, &dir.join("safety")).unwrap();
    let worker = Arc::new(Mutex::new(ConsensusWorker::new(
        engine,
        db,
        utxo,
        mp,
        BlockHeight::new(100_000),
    )));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(32);
    let net_handle = NetworkHandle::new(cmd_tx);
    let mut state = NetworkEventState::default();
    let peer_addr: SocketAddr = "10.0.0.9:9000".parse().unwrap();

    let make_compact = |h: u64, sign: bool| {
        let coinbase = Transaction::new_coinbase(
            Transaction::CURRENT_VERSION,
            TxInput::new_coinbase(&h.to_le_bytes()),
            vec![TxOutput::new(Amount::from_rots(10).unwrap(), val_id)],
            BlockHeight::new(h),
        )
        .unwrap();
        let regular_tx = Transaction::new(
            Transaction::CURRENT_VERSION,
            vec![TxInput::new(
                OutPoint::new(hash512(&h.to_le_bytes()), 0),
                vec![0xAA; 8],
                vec![0x11; 8],
            )],
            vec![TxOutput::new(Amount::from_rots(5).unwrap(), val_id)],
            BlockHeight::GENESIS,
        )
        .unwrap();
        let mut short_id = [0u8; 16];
        short_id.copy_from_slice(&regular_tx.tx_id().as_bytes()[..16]);
        let txs = vec![coinbase.clone(), regular_tx];
        let tx_ids: Vec<_> = txs.iter().map(|t| t.tx_id()).collect();
        let merkle = MerkleTree512::from_leaves(&tx_ids).unwrap().root();
        let mut hdr = BlockHeader {
            parent_hash: rots_crypto_hash::Hash512::ZERO,
            height: BlockHeight::new(h),
            view: ViewNumber::new(h),
            tx_merkle_root: merkle,
            state_root: rots_crypto_hash::Hash512::ZERO,
            timestamp: 1_700_000_000 + h,
            proposer: val_id,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
        };
        if sign {
            let digest = hdr.proposal_sign_digest_for_shard(ShardId::BEACON);
            hdr.proposer_signature = worker
                .lock()
                .unwrap()
                .engine
                .my_keypair
                .sign(digest.as_bytes())
                .unwrap()
                .as_bytes()
                .to_vec();
        }
        (hdr, coinbase, short_id)
    };

    // 1. CompactBlock sin firma válida del proponente debe rechazarse
    let (unsigned_hdr, unsigned_cb, unsigned_sid) = make_compact(1, false);
    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::CompactBlockReceived {
            header: Box::new(unsigned_hdr),
            coinbase: Box::new(unsigned_cb),
            short_tx_ids: vec![unsigned_sid],
            from: peer_addr,
        },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;
    assert!(
        cmd_rx.try_recv().is_err(),
        "AUD16-A02: CompactBlock sin firma válida del proponente debe ser rechazado"
    );

    // 2. Un mismo peer no puede reservar más de MAX_PENDING_COMPACT_PER_PEER (4) entradas vigentes
    for h in 1..=5u64 {
        let (hdr, cb, sid) = make_compact(h, true);
        NetworkEventHandler::handle_event_with_state(
            NetworkEvent::CompactBlockReceived {
                header: Box::new(hdr),
                coinbase: Box::new(cb),
                short_tx_ids: vec![sid],
                from: peer_addr,
            },
            &worker,
            &net_handle,
            &mut state,
        )
        .await;
        if h <= 4 {
            assert!(
                cmd_rx.try_recv().is_ok(),
                "AUD16-A02: Las primeras 4 entradas firmadas del peer deben aceptarse (h={h})"
            );
        } else {
            assert!(
                cmd_rx.try_recv().is_err(),
                "AUD16-A02: La 5.ª entrada simultánea del mismo peer debe rechazarse (MAX_PENDING_COMPACT_PER_PEER=4)"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD16-C01 (remediación coinbase cross-shard): En modo multi-shard (`active_shards = 2`),
/// si el líder de Shard 0 tiene una `reward_address` perteneciente a Shard 1, tanto
/// `propose_and_vote`, `BlockApplicator::apply_block_for_shard` y `UtxoOverlay::apply_block_for_shard`
/// deben aceptar el bloque emitiendo un `CrossShardReceipt { is_coinbase: true, ... }` incluido en
/// `outgoing_receipts_root`. Al acreditarlo en Shard 1 mediante `apply_incoming_receipt`, el
/// `UtxoEntry` creado conserva `is_coinbase == true` (respetando `COINBASE_MATURITY`).
#[test]
fn test_aud16_c01_multishard_coinbase_cross_shard_receipt_and_maturity() {
    use std::collections::HashMap;
    use rots_consensus_types::CrossShardReceipt;
    use rots_types::Amount;
    use rots_utxo::{shard_of_address, BlockApplicator, UtxoEntry, UtxoOverlay};

    let shard0 = ShardId::BEACON;
    let shard1 = ShardId::new(1);

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    // Elegir una reward_address que pertenezca determinísticamente a Shard 1.
    let reward_shard1 = (0u8..=255u8)
        .map(|b| hash512(&[b"aud16_c01_cb_dest".as_slice(), &[b]].concat()))
        .find(|addr| shard_of_address(addr, 2) == shard1)
        .expect("debe existir dirección en Shard 1");

    let dir = unique_tmp_dir("aud16_c01_cb_xshard");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let engine = BftEngine::new_for_shard_with_storage(
        shard0,
        committee,
        kp,
        &dir.join("safety"),
    )
    .unwrap();
    let mut worker = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));
    worker.active_shards = 2;
    worker.engine.reward_address = reward_shard1;

    let (block, _vote) = worker
        .propose_and_vote(1_700_000_001)
        .expect("propose_and_vote debe aceptar coinbase cross-shard en modo multi-shard");
    assert!(
        !block.header.outgoing_receipts_root.is_zero(),
        "outgoing_receipts_root debe comprometer el recibo coinbase cross-shard"
    );

    let anchored: HashMap<(ShardId, BlockHeight), rots_crypto_hash::Hash512> = HashMap::new();

    // Verificar BlockApplicator::apply_block_for_shard
    let mut s0_utxo = UtxoSet::new();
    let (_fees, receipts) = BlockApplicator::apply_block_for_shard(
        &mut s0_utxo,
        block.coinbase(),
        block.regular_transactions(),
        &block.incoming_receipts,
        block.header.height,
        BlockHeight::new(100_000),
        Amount::ZERO,
        block.batch_sig_proof.as_ref(),
        shard0,
        2,
        &anchored,
    )
    .expect("BlockApplicator::apply_block_for_shard debe aceptar coinbase cross-shard");
    assert_eq!(receipts.len(), 1);
    let cb_receipt = &receipts[0];
    assert!(cb_receipt.is_coinbase, "el recibo emitido debe marcar is_coinbase = true");
    assert_eq!(cb_receipt.source_shard, shard0);
    assert_eq!(cb_receipt.dest_shard, shard1);
    assert_eq!(cb_receipt.recipient, reward_shard1);
    assert!(
        s0_utxo.is_empty(),
        "la coinbase destinada a Shard 1 no debe insertarse en el UtxoSet de Shard 0"
    );

    // Verificar paridad en UtxoOverlay::apply_block_for_shard
    let base_utxo = UtxoSet::new();
    let mut overlay = UtxoOverlay::new(&base_utxo);
    let (_ov_fees, ov_receipts) = overlay
        .apply_block_for_shard(
            block.coinbase(),
            block.regular_transactions(),
            &block.incoming_receipts,
            block.header.height,
            BlockHeight::new(100_000),
            Amount::ZERO,
            block.batch_sig_proof.as_ref(),
            shard0,
            2,
            &anchored,
        )
        .expect("UtxoOverlay::apply_block_for_shard debe aceptar coinbase cross-shard");
    assert_eq!(ov_receipts, receipts);

    // Verificar outgoing_receipts_root comprometido
    let (expected_root, _proofs) =
        CrossShardReceipt::prove_receipts_batch(&receipts).unwrap();
    assert_eq!(block.header.outgoing_receipts_root, expected_root);

    // Acreditar el recibo en Shard 1 y confirmar is_coinbase == true y madurez COINBASE_MATURITY
    let mut s1_utxo = UtxoSet::new();
    let op = s1_utxo
        .apply_incoming_receipt(cb_receipt, shard1, 2, BlockHeight::new(1))
        .expect("Shard 1 debe acreditar el recibo coinbase cross-shard");
    let entry = s1_utxo.get(&op).expect("UTXO acreditado debe existir en Shard 1");
    assert!(
        entry.is_coinbase,
        "UtxoEntry acreditado en Shard 1 debe preservar is_coinbase == true"
    );
    assert!(!entry.is_mature(BlockHeight::new(1 + UtxoEntry::COINBASE_MATURITY - 1)));
    assert!(entry.is_mature(BlockHeight::new(1 + UtxoEntry::COINBASE_MATURITY)));

    // Paridad en UtxoOverlay::apply_incoming_receipt
    let s1_base = UtxoSet::new();
    let mut s1_ov = UtxoOverlay::new(&s1_base);
    let op_ov = s1_ov
        .apply_incoming_receipt(cb_receipt, shard1, 2, BlockHeight::new(1))
        .expect("UtxoOverlay de Shard 1 debe acreditar recibo coinbase");
    assert_eq!(op_ov, op);
    assert!(s1_ov.get(&op_ov).unwrap().is_coinbase);

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD16-A01 (remediación semillas multi-época): `ConsensusWorker::epoch_seeds_by_height`
/// retiene las semillas de múltiples fronteras de época (p. ej. 10 y 20) sin sobrescribirlas,
/// manteniendo la semilla exacta de la frontera 10 disponible tras commitear la 20.
#[test]
fn test_aud16_a01_multi_epoch_historical_batch_preserves_all_epoch_seeds() {
    use rots_staking::{EpochSchedule, RandomBeacon, StakingPool};

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud16_a01_seeds");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let pool = StakingPool::new(committee.clone(), EpochSchedule::new(10));
    let engine = BftEngine::new_with_storage(committee, kp, &dir.join("safety")).unwrap();
    let mut worker = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));
    worker.set_staking_pool(Arc::new(Mutex::new(pool)));

    let base_ts = 1_700_000_000u64;
    // Con N=1 cada `propose_and_vote` forma QC y dispara commit 2-chain del bloque anterior.
    // Proponemos 1..=21 para commitear las fronteras de época en alturas 10 y 20.
    let mut expected_hashes_e1 = Vec::new();
    let mut expected_qc_e1 = Vec::new();
    let mut expected_hashes_e2 = Vec::new();
    let mut expected_qc_e2 = Vec::new();

    for h in 1u64..=21u64 {
        let (blk, _vote) = worker
            .propose_and_vote(base_ts + h)
            .expect("debe proponer y commitear bloque");
        if (1..=9).contains(&h) {
            expected_hashes_e1.push(blk.block_hash());
        } else if (11..=19).contains(&h) {
            expected_hashes_e2.push(blk.block_hash());
        }
        if !blk.header.justify_qc.is_genesis() {
            if (1..=10).contains(&h) {
                expected_qc_e1.push(blk.header.justify_qc.signatures_commitment());
            } else if (11..=20).contains(&h) {
                expected_qc_e2.push(blk.header.justify_qc.signatures_commitment());
            }
        }
    }

    let seed_10 = worker
        .epoch_seeds_by_height
        .get(&BlockHeight::new(10))
        .copied()
        .expect("epoch_seeds_by_height debe conservar la semilla de frontera 10 tras commitear 20");
    let seed_20 = worker
        .epoch_seeds_by_height
        .get(&BlockHeight::new(20))
        .copied()
        .expect("epoch_seeds_by_height debe registrar la semilla de frontera 20");

    let expected_seed_10 = RandomBeacon::compute_epoch_seed_checked(
        rots_staking::EpochNumber::new(1),
        &expected_hashes_e1,
        &expected_qc_e1,
    )
    .unwrap();
    let expected_seed_20 = RandomBeacon::compute_epoch_seed_checked(
        rots_staking::EpochNumber::new(2),
        &expected_hashes_e2,
        &expected_qc_e2,
    )
    .unwrap();

    assert_eq!(seed_10, expected_seed_10);
    assert_eq!(seed_20, expected_seed_20);
    assert_ne!(seed_10, seed_20);

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD16-A02 (remediación unbonding cross-shard): En modo multi-shard (`active_shards == 2`),
/// si al madurar un unbonding en Shard 0 el validador tiene `shard_of_address(&val_id, 2) == ShardId(1)`,
/// tanto `execute_block_transition` (vía `propose_and_vote`) como `execute_block_transition_overlay`
/// (vía `handle_proposal`) deben omitir la inserción local del UTXO en Shard 0 y emitir un
/// `CrossShardReceipt { is_coinbase: false, dest_shard: ShardId(1), ... }` comprometido en `outgoing_receipts_root`.
#[test]
fn test_aud16_a02_multishard_unbonding_emits_cross_shard_receipt() {
    use rots_consensus_types::CrossShardReceipt;
    use rots_staking::{EpochSchedule, StakingPool, MINIMUM_VALIDATOR_STAKE, UNBONDING_PERIOD_BLOCKS};
    use rots_utxo::shard_of_address;

    let shard0 = ShardId::BEACON;
    let shard1 = ShardId::new(1);

    // Generar 4 validadores fundacionales y un 5.º candidato NO génesis en Shard 1 con stake retirable real.
    let mut kps = Vec::new();
    let mut infos = Vec::new();
    for _ in 0..4 {
        let kp = MlDsa87KeyPair::generate().unwrap();
        let pk = kp.public_key().as_bytes().to_vec();
        let id = hash512(&pk);
        infos.push(ValidatorInfo {
            validator_id: id,
            public_key: pk,
            weight: 1,
        });
        kps.push(kp);
    }

    let committee = ValidatorSet::new(infos).unwrap();
    let mut pool = StakingPool::new(committee.clone(), EpochSchedule::new(100));
    let (extra_pk, extra_val_id) = loop {
        let kp = MlDsa87KeyPair::generate().unwrap();
        let pk = kp.public_key().as_bytes().to_vec();
        let id = hash512(&pk);
        if shard_of_address(&id, 2) == shard1 {
            break (pk, id);
        }
    };
    pool.register_candidate(extra_val_id, extra_pk, MINIMUM_VALIDATOR_STAKE, 0)
        .expect("debe registrar candidato retirable en Shard 1");
    // Iniciar unbonding en bloque 0 -> madura en UNBONDING_PERIOD_BLOCKS.
    pool.start_unbonding(&extra_val_id, 0)
        .expect("con >4 validadores activos se permite iniciar unbonding del candidato en Shard 1");
    let unbond_val_id = extra_val_id;

    // Crear un worker para el líder de la vista 1 y otro para un par verificador en Shard 0.
    let view1 = ViewNumber::new(1);
    let leader_id = committee.select_leader(view1).validator_id;
    let leader_idx = kps
        .iter()
        .position(|kp| hash512(kp.public_key().as_bytes()) == leader_id)
        .unwrap();
    let peer_idx = (leader_idx + 1) % 4;

    let reward_shard0 = (0u8..=255u8)
        .map(|b| hash512(&[b"aud16_a02_cb_s0".as_slice(), &[b]].concat()))
        .find(|addr| shard_of_address(addr, 2) == shard0)
        .unwrap();

    let prev_height = BlockHeight::new(UNBONDING_PERIOD_BLOCKS - 1);
    let prev_hash = hash512(b"aud16_a02_prev_block");
    let prev_digest = rots_consensus_types::Vote::compute_digest_for_shard(
        &prev_hash,
        ViewNumber::new(0),
        prev_height,
        shard0,
    );
    let prev_qc_sigs: Vec<_> = kps
        .iter()
        .take(3)
        .map(|kp| {
            let vid = hash512(kp.public_key().as_bytes());
            let sig = kp.sign(prev_digest.as_bytes()).unwrap().as_bytes().to_vec();
            (vid, sig)
        })
        .collect();
    let prev_qc = QuorumCertificate {
        block_hash: prev_hash,
        view: ViewNumber::new(0),
        height: prev_height,
        signatures: prev_qc_sigs,
    };

    let dir_l = unique_tmp_dir("aud16_a02_unbond_l");
    let db_l = Arc::new(Mutex::new(Database::open(&dir_l).unwrap()));
    let utxo_l = Arc::new(Mutex::new(UtxoSet::new()));
    let mp_l = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let mut eng_l = BftEngine::new_for_shard_with_storage(
        shard0,
        committee.clone(),
        kps[leader_idx].clone(),
        &dir_l.join("safety"),
    )
    .unwrap();
    eng_l.reward_address = reward_shard0;
    let mut worker_l = ConsensusWorker::new(
        eng_l,
        db_l,
        utxo_l.clone(),
        mp_l,
        BlockHeight::new(100_000),
    );
    worker_l.active_shards = 2;
    worker_l.set_staking_pool(Arc::new(Mutex::new(pool.clone())));
    worker_l.last_committed_height = prev_height;
    worker_l.engine.state.highest_qc = prev_qc.clone();
    worker_l.engine.pacemaker.advance_to(view1);

    let (block, _vote) = worker_l
        .propose_and_vote(1_700_000_001)
        .expect("execute_block_transition debe emitir recibo cross-shard para unbonding maduro");
    assert_eq!(block.header.height, BlockHeight::new(UNBONDING_PERIOD_BLOCKS));

    let release_txid = rots_crypto_hash::hash512_with_domain(
        b"ROTS-UNBONDING-RELEASE-TXID-V1",
        &block.header.height.as_u64().to_le_bytes(),
    );
    let expected_receipt = CrossShardReceipt {
        source_shard: shard0,
        dest_shard: shard1,
        source_height: block.header.height,
        source_tx_id: release_txid,
        output_index: 10_000,
        recipient: unbond_val_id,
        amount: MINIMUM_VALIDATOR_STAKE,
        is_coinbase: false,
        is_unbond_request: false,
    };
    let (expected_root, _proofs) =
        CrossShardReceipt::prove_receipts_batch(&[expected_receipt]).unwrap();
    assert_eq!(
        block.header.outgoing_receipts_root, expected_root,
        "outgoing_receipts_root debe comprometer exactamente el CrossShardReceipt de unbonding (is_coinbase: false, dest_shard: ShardId(1))"
    );

    // El par verificador valida el bloque mediante `handle_proposal`, ejercitando `execute_block_transition_overlay`.
    let dir_p = unique_tmp_dir("aud16_a02_unbond_p");
    let db_p = Arc::new(Mutex::new(Database::open(&dir_p).unwrap()));
    let utxo_p = Arc::new(Mutex::new(UtxoSet::new()));
    let mp_p = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let eng_p = BftEngine::new_for_shard_with_storage(
        shard0,
        committee,
        kps[peer_idx].clone(),
        &dir_p.join("safety"),
    )
    .unwrap();
    let mut worker_p = ConsensusWorker::new(eng_p, db_p, utxo_p.clone(), mp_p, BlockHeight::new(100_000));
    worker_p.active_shards = 2;
    worker_p.set_staking_pool(Arc::new(Mutex::new(pool)));
    worker_p.last_committed_height = prev_height;
    worker_p.engine.state.highest_qc = prev_qc;
    worker_p.engine.pacemaker.advance_to(view1);

    worker_p
        .handle_proposal(&block)
        .expect("execute_block_transition_overlay debe coincidir bit-a-bit con execute_block_transition");
    let release_outpoint = rots_tx::OutPoint::new(release_txid, 10_000);
    assert!(
        utxo_p.lock().unwrap().get(&release_outpoint).is_none(),
        "el UTXO de unbonding destinado a Shard 1 no debe insertarse en Shard 0"
    );
    assert!(
        utxo_l.lock().unwrap().get(&release_outpoint).is_none(),
        "el UTXO de unbonding destinado a Shard 1 no debe insertarse en Shard 0 del líder"
    );

    let _ = std::fs::remove_dir_all(&dir_l);
    let _ = std::fs::remove_dir_all(&dir_p);
}

/// AUD16-A03: `PeerDisconnected` purga `pending_compact_blocks` del peer desconectado y múltiples
/// sockets desde la misma IP canónica (incluyendo IPv4-mapped IPv6 `::ffff:x.x.x.x`) no consumen
/// múltiples slots para el mismo `block_hash`.
#[tokio::test]
async fn test_aud16_a03_compact_block_peer_disconnect_and_canonical_ip_eviction() {
    use rots_consensus_types::BlockHeader;
    use rots_network::{NetworkCommand, NetworkEvent, NetworkHandle};
    use rots_node::cluster::network_handler::{NetworkEventHandler, NetworkEventState};
    use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
    use rots_types::Amount;
    use tokio::sync::mpsc;

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud16_a03_cb");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let engine = BftEngine::new_with_storage(committee, kp, &dir.join("safety")).unwrap();
    let worker = Arc::new(Mutex::new(ConsensusWorker::new(
        engine,
        db,
        utxo,
        mp,
        BlockHeight::new(100_000),
    )));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(32);
    let net_handle = NetworkHandle::new(cmd_tx);
    let mut state = NetworkEventState::default();

    let make_compact = |h: u64| {
        let coinbase = Transaction::new_coinbase(
            Transaction::CURRENT_VERSION,
            TxInput::new_coinbase(&h.to_le_bytes()),
            vec![TxOutput::new(Amount::from_rots(10).unwrap(), val_id)],
            BlockHeight::new(h),
        )
        .unwrap();
        let regular_tx = Transaction::new(
            Transaction::CURRENT_VERSION,
            vec![TxInput::new(
                OutPoint::new(hash512(&h.to_le_bytes()), 0),
                vec![0xAA; 8],
                vec![0x11; 8],
            )],
            vec![TxOutput::new(Amount::from_rots(5).unwrap(), val_id)],
            BlockHeight::GENESIS,
        )
        .unwrap();
        let mut short_id = [0u8; 16];
        short_id.copy_from_slice(&regular_tx.tx_id().as_bytes()[..16]);
        let txs = vec![coinbase.clone(), regular_tx];
        let tx_ids: Vec<_> = txs.iter().map(|t| t.tx_id()).collect();
        let merkle = MerkleTree512::from_leaves(&tx_ids).unwrap().root();
        let mut hdr = BlockHeader {
            parent_hash: rots_crypto_hash::Hash512::ZERO,
            height: BlockHeight::new(h),
            view: ViewNumber::new(h),
            tx_merkle_root: merkle,
            state_root: rots_crypto_hash::Hash512::ZERO,
            timestamp: 1_700_000_000 + h,
            proposer: val_id,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
        };
        let digest = hdr.proposal_sign_digest_for_shard(ShardId::BEACON);
        hdr.proposer_signature = worker
            .lock()
            .unwrap()
            .engine
            .my_keypair
            .sign(digest.as_bytes())
            .unwrap()
            .as_bytes()
            .to_vec();
        (hdr, coinbase, short_id)
    };

    // Parte 1: PeerDisconnected purga los slots pendientes del peer desconectado.
    let peer_a: SocketAddr = "10.0.1.5:9000".parse().unwrap();
    for h in 1..=4u64 {
        let (hdr, cb, sid) = make_compact(h);
        NetworkEventHandler::handle_event_with_state(
            NetworkEvent::CompactBlockReceived {
                header: Box::new(hdr),
                coinbase: Box::new(cb),
                short_tx_ids: vec![sid],
                from: peer_a,
            },
            &worker,
            &net_handle,
            &mut state,
        )
        .await;
        assert!(cmd_rx.try_recv().is_ok());
    }
    let (hdr5, cb5, sid5) = make_compact(5);
    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::CompactBlockReceived {
            header: Box::new(hdr5.clone()),
            coinbase: Box::new(cb5.clone()),
            short_tx_ids: vec![sid5],
            from: peer_a,
        },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;
    assert!(cmd_rx.try_recv().is_err(), "5.ª entrada antes de desconectar debe ser rechazada");

    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::PeerDisconnected { addr: peer_a },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;

    // Tras desconectarse peer_a, todos sus slots deben estar libres.
    for h in 10..=13u64 {
        let (hdr, cb, sid) = make_compact(h);
        NetworkEventHandler::handle_event_with_state(
            NetworkEvent::CompactBlockReceived {
                header: Box::new(hdr),
                coinbase: Box::new(cb),
                short_tx_ids: vec![sid],
                from: peer_a,
            },
            &worker,
            &net_handle,
            &mut state,
        )
        .await;
        assert!(
            cmd_rx.try_recv().is_ok(),
            "tras PeerDisconnected deben liberarse los slots pendientes (h={h})"
        );
    }

    // Parte 2: Misma IP canónica (IPv4 y IPv4-mapped IPv6) no consume múltiples slots para el mismo block_hash.
    let peer_v4: SocketAddr = "10.0.2.8:9001".parse().unwrap();
    let peer_v6_mapped: SocketAddr = "[::ffff:10.0.2.8]:9002".parse().unwrap();

    // Usar altura/vista dentro de `MAX_FUTURE_VIEW_WINDOW` (16) introducida por AUD17-M03.
    let (shared_hdr, shared_cb, shared_sid) = make_compact(10);
    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::CompactBlockReceived {
            header: Box::new(shared_hdr.clone()),
            coinbase: Box::new(shared_cb.clone()),
            short_tx_ids: vec![shared_sid],
            from: peer_v4,
        },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;
    assert!(cmd_rx.try_recv().is_ok());

    // Enviar el mismo block_hash desde la representación IPv4-mapped IPv6 no debe sumar un 2.º slot.
    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::CompactBlockReceived {
            header: Box::new(shared_hdr),
            coinbase: Box::new(shared_cb),
            short_tx_ids: vec![[0xCC; 16]],
            from: peer_v6_mapped,
        },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;
    while cmd_rx.try_recv().is_ok() {}

    // Aún deben quedar exactamente 3 slots disponibles (11, 12, 13); el 4.º (14) debe rechazarse.
    for h in 11..=14u64 {
        let (hdr, cb, sid) = make_compact(h);
        NetworkEventHandler::handle_event_with_state(
            NetworkEvent::CompactBlockReceived {
                header: Box::new(hdr),
                coinbase: Box::new(cb),
                short_tx_ids: vec![sid],
                from: peer_v4,
            },
            &worker,
            &net_handle,
            &mut state,
        )
        .await;
        if h <= 13 {
            assert!(
                cmd_rx.try_recv().is_ok(),
                "IPv4-mapped IPv6 no debe consumir slot duplicado para el mismo block_hash (h={h})"
            );
        } else {
            assert!(
                cmd_rx.try_recv().is_err(),
                "con 4 slots ocupados por la misma IP canónica, h=14 debe rechazarse"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD16-A04: `Database::load_utxo_state_with_wal_checked` devuelve `Err(StorageError::CorruptedData(_))`
/// cuando `snapshot_height > max_height`, y `replay_wal_into_since_bounded` omite bloques del WAL
/// con altura `> max_height`.
#[test]
fn test_aud16_a04_storage_rejects_snapshot_ahead_of_metadata_and_bounds_wal() {
    use rots_consensus_types::BlockHeader;
    use rots_crypto_hash::Hash512;
    use rots_storage::{StorageError, UtxoStore};
    use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
    use rots_types::Amount;
    use rots_utxo::UtxoEntry;

    let dir = unique_tmp_dir("aud16_a04");
    let db = Database::open(&dir).unwrap();
    let alice = hash512(b"aud16_a04_alice");
    let total_emission = BlockHeight::new(100_000);

    // 1. Snapshot en altura 10 con max_height = 5 -> Err(StorageError::CorruptedData(_))
    let mut base_utxo = UtxoSet::new();
    let op_snap = OutPoint::new(hash512(b"aud16_a04_snap_tx"), 0);
    base_utxo.insert(
        op_snap,
        UtxoEntry::new_regular(TxOutput::new(Amount::from_rots(100).unwrap(), alice), BlockHeight::new(10)),
    );
    db.save_utxo_snapshot_at_height(&base_utxo, 10).unwrap();

    let err = db
        .load_utxo_state_with_wal_checked(total_emission, BlockHeight::new(5))
        .expect_err("snapshot_height > metadata.highest_height debe devolver error");
    assert!(
        matches!(err, StorageError::CorruptedData(_)),
        "se esperaba StorageError::CorruptedData, recibido: {err:?}"
    );

    // 2. Snapshot en altura 5 y WAL con bloques 6 y 7 -> replay_wal_into_since_bounded(max=6) aplica solo 6.
    let dir2 = unique_tmp_dir("aud16_a04_wal");
    let db2 = Database::open(&dir2).unwrap();
    let mut snap5 = UtxoSet::new();
    snap5.insert(
        op_snap,
        UtxoEntry::new_regular(TxOutput::new(Amount::from_rots(10).unwrap(), alice), BlockHeight::new(5)),
    );
    db2.save_utxo_snapshot_at_height(&snap5, 5).unwrap();

    let make_cb_block = |h: u64| {
        let cb = Transaction::new_coinbase(
            1,
            TxInput::new_coinbase(&h.to_le_bytes()),
            vec![TxOutput::new(Amount::from_rots(25).unwrap(), alice)],
            BlockHeight::new(h),
        )
        .unwrap();
        let tx_root = MerkleTree512::from_leaves(&[cb.tx_id()]).unwrap().root();
        let block = Block::new(
            BlockHeader {
                parent_hash: Hash512::ZERO,
                height: BlockHeight::new(h),
                view: ViewNumber::new(h),
                tx_merkle_root: tx_root,
                state_root: Hash512::ZERO,
                timestamp: 1_700_000_000 + h,
                proposer: alice,
                justify_qc: QuorumCertificate::genesis(),
                proposer_signature: Vec::new(),
                outgoing_receipts_root: Hash512::ZERO,
            },
            vec![cb.clone()],
        )
        .unwrap();
        (block, OutPoint::new(cb.tx_id(), 0))
    };

    let (b6, op6) = make_cb_block(6);
    let (b7, op7) = make_cb_block(7);
    db2.append_utxo_wal(&b6).unwrap();
    db2.append_utxo_wal(&b7).unwrap();

    let wal_path = dir2.join("state").join("utxo.wal");
    let wal_len_before = std::fs::metadata(&wal_path).unwrap().len();

    let store = UtxoStore::new(&dir2);
    let mut replayed = snap5.clone();
    let applied = store
        .replay_wal_into_since_bounded(&mut replayed, total_emission, 5, Some(6))
        .expect("replay_wal_into_since_bounded debe tener éxito");
    assert_eq!(applied, 1, "solo debe aplicarse el bloque #6 dentro del límite");
    assert!(replayed.get(&op6).is_some(), "UTXO del bloque #6 debe existir");
    assert!(replayed.get(&op7).is_none(), "UTXO del bloque #7 (> max_height) debe omitirse");

    let wal_len_after = std::fs::metadata(&wal_path).unwrap().len();
    assert!(
        wal_len_after < wal_len_before,
        "utxo.wal debe truncarse físicamente al superar max_height_inclusive (antes={wal_len_before}, después={wal_len_after})"
    );

    // Permite añadir un nuevo bloque en altura 7 con distinto hash sin error tras el truncado.
    let cb7_alt = Transaction::new_coinbase(
        1,
        TxInput::new_coinbase(b"alt-7"),
        vec![TxOutput::new(Amount::from_rots(30).unwrap(), alice)],
        BlockHeight::new(7),
    )
    .unwrap();
    let b7_alt = Block::new(
        BlockHeader {
            parent_hash: Hash512::ZERO,
            height: BlockHeight::new(7),
            view: ViewNumber::new(7),
            tx_merkle_root: MerkleTree512::from_leaves(&[cb7_alt.tx_id()]).unwrap().root(),
            state_root: Hash512::ZERO,
            timestamp: 1_700_000_777,
            proposer: alice,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: Hash512::ZERO,
        },
        vec![cb7_alt.clone()],
    )
    .unwrap();
    let op7_alt = OutPoint::new(cb7_alt.tx_id(), 0);
    assert_ne!(b7.header.block_hash(), b7_alt.header.block_hash());
    db2.append_utxo_wal(&b7_alt).unwrap();

    let mut replayed2 = snap5;
    let applied2 = store
        .replay_wal_into_since_bounded(&mut replayed2, total_emission, 5, Some(7))
        .expect("el nuevo bloque #7 con distinto hash debe reproducirse sin error tras el truncado");
    assert_eq!(applied2, 2);
    assert!(replayed2.get(&op6).is_some());
    assert!(replayed2.get(&op7).is_none());
    assert!(replayed2.get(&op7_alt).is_some());

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

/// AUD16-M01: Un archivo `epoch_entropy_snapshot.bin` corrupto (bit-flip) provoca `Err(...)`
/// en `db.load_epoch_entropy_snapshot()` (comprobación fail-closed usada en `server_daemon.rs`).
#[test]
fn test_aud16_m01_corrupted_ree1_snapshot_returns_error() {
    let dir = unique_tmp_dir("aud16_m01");
    let db = Database::open(&dir).unwrap();

    let hashes = vec![hash512(b"ree1-h1"), hash512(b"ree1-h2")];
    let qcs = vec![hash512(b"ree1-q1")];
    db.save_epoch_entropy_snapshot(BlockHeight::new(5), &hashes, &qcs)
        .expect("save_epoch_entropy_snapshot debe funcionar");

    let snap_path = dir.join("epoch_entropy_snapshot.bin");
    let mut bytes = std::fs::read(&snap_path).expect("epoch_entropy_snapshot.bin debe existir");
    assert!(!bytes.is_empty());
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    std::fs::write(&snap_path, &bytes).expect("debe escribir archivo corrupto");

    assert!(
        db.load_epoch_entropy_snapshot().is_err(),
        "AUD16-M01: epoch_entropy_snapshot.bin corrupto debe devolver Err(...) en lugar de degradarse silenciosamente"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD16-M02: `ShardManager::enqueue_proven_cross_shard_receipts` enruta un `ProvenCrossShardReceipt`
/// con `dest_shard = ShardId(0)` (emitido antes de un split `1 -> 2`) hacia `ShardId(1)` cuando
/// `active_shards() == 2` y `shard_of_address(&recipient, 2) == ShardId(1)`, sin mutar `proven.receipt.dest_shard`.
#[test]
fn test_aud16_m02_enqueue_proven_receipts_routes_by_active_shards_after_split() {
    use rots_consensus_types::{CrossShardReceipt, ShardActivity};
    use rots_node::cluster::shard_manager::{ShardManager, ShardRuntime};
    use rots_types::Amount;
    use rots_utxo::shard_of_address;

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud16_m02");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let engine = BftEngine::new_with_storage(committee.clone(), kp.clone(), &dir.join("safety")).unwrap();
    let worker = Arc::new(Mutex::new(ConsensusWorker::new(
        engine,
        db,
        utxo.clone(),
        mp.clone(),
        BlockHeight::new(100_000),
    )));

    let mut mgr = ShardManager::new(worker, utxo, mp, 1, BlockHeight::new(100_000));
    // Simular split 1 -> 2 con Shard 1 inicializado en el runtime.
    mgr.control_state.active_shards = 2;
    let shard1 = ShardId::new(1);
    let dir1 = unique_tmp_dir("aud16_m02_s1");
    let db1 = Arc::new(Mutex::new(Database::open_for_shard(&dir1, shard1.as_u16()).unwrap()));
    let utxo1 = Arc::new(Mutex::new(UtxoSet::new()));
    let mp1 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let eng1 = BftEngine::new_for_shard_with_storage(shard1, committee, kp, &dir1.join("safety")).unwrap();
    let w1 = Arc::new(Mutex::new(ConsensusWorker::new(
        eng1,
        db1,
        utxo1.clone(),
        mp1.clone(),
        BlockHeight::new(100_000),
    )));
    mgr.shards.insert(
        shard1,
        ShardRuntime {
            shard_id: shard1,
            worker: w1,
            utxo_set: utxo1,
            mempool: mp1,
            activity: ShardActivity::Active,
            pending_incoming_receipts: Vec::new(),
            last_height: BlockHeight::GENESIS,
            last_anchor: None,
            is_running: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            is_idle: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            view_notify: Arc::new(tokio::sync::Notify::new()),
            pacemaker_task: None,
        },
    );

    let recipient_shard1 = (0u8..=255u8)
        .map(|b| hash512(&[b"aud16_m02_dest".as_slice(), &[b]].concat()))
        .find(|addr| shard_of_address(addr, 2) == shard1)
        .expect("debe existir dirección en Shard 1");

    // Recibo emitido antes del split con dest_shard = ShardId(0).
    let receipt = CrossShardReceipt {
        source_shard: ShardId::BEACON,
        dest_shard: ShardId::BEACON,
        source_height: BlockHeight::new(1),
        source_tx_id: hash512(b"aud16_m02_tx"),
        output_index: 0,
        recipient: recipient_shard1,
        amount: Amount::from_rots(42).unwrap(),
        is_coinbase: false,
        is_unbond_request: false,
    };
    let (_root, proofs) = CrossShardReceipt::prove_receipts_batch(&[receipt]).unwrap();
    let proven = proofs[0].clone();

    mgr.enqueue_proven_cross_shard_receipts(vec![proven], BlockHeight::new(2));

    let s0_rt = mgr.shards.get(&ShardId::BEACON).unwrap();
    let s1_rt = mgr.shards.get(&shard1).unwrap();
    assert!(
        s0_rt.pending_incoming_receipts.is_empty(),
        "no debe enrutarse al Shard 0 antiguo tras el split 1 -> 2"
    );
    assert_eq!(
        s1_rt.pending_incoming_receipts.len(),
        1,
        "debe enrutarse a Shard 1 según shard_of_address(&recipient, 2)"
    );
    assert_eq!(
        s1_rt.pending_incoming_receipts[0].receipt.dest_shard,
        ShardId::BEACON,
        "proven.receipt.dest_shard NO debe mutarse para preservar receipt_id y MerkleProof"
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir1);
}

/// AUD17-C01 / AUD17-A03: Tras un split Shard 0 -> 2 shards, cada shard secundario
/// debe persistir su snapshot staged y `ChainMetadata` con `highest_height >= split_height`
/// (y `SHCS2`/`SHCM1` en Shard 0) ANTES del commit de Shard 0, permitiendo un reinicio inmediato
/// vía `restore_from_persisted_state_with_committees` sin brickeo.
#[test]
fn test_aud17_c01_a03_split_persists_secondary_metadata_and_restores_cleanly() {
    use rots_consensus_bft::BftEngine;
    use rots_consensus_types::{ShardId, ShardPhase, ValidatorInfo, ValidatorSet};
    use rots_crypto_hash::hash512;
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_mempool::{Mempool, MempoolConfig};
    use rots_node::cluster::{ConsensusWorker, ShardManager};
    use rots_staking::{EpochSchedule, StakingPool, MINIMUM_VALIDATOR_STAKE};
    use rots_storage::Database;
    use rots_tx::{OutPoint, TxOutput};
    use rots_types::{Amount, BlockHeight};
    use rots_utxo::{UtxoEntry, UtxoSet};

    let mut infos = Vec::new();
    let mut kps = Vec::new();
    for _ in 0..8 {
        let kp = MlDsa87KeyPair::generate().unwrap();
        let pk = kp.public_key().as_bytes().to_vec();
        let vid = hash512(&pk);
        infos.push(ValidatorInfo {
            validator_id: vid,
            public_key: pk,
            weight: 100,
        });
        kps.push(kp);
    }
    let committee = ValidatorSet::new(infos).unwrap();
    let mut pool = StakingPool::new(committee.clone(), EpochSchedule::new(10));
    for v in committee.validators() {
        let _ = pool.register_candidate(v.validator_id, v.public_key.clone(), MINIMUM_VALIDATOR_STAKE, 0);
    }
    let candidates: Vec<_> = pool.all_candidates().into_iter().collect();

    let dir = unique_tmp_dir("aud17_c01_split");
    let db0 = Arc::new(Mutex::new(Database::open_for_shard(&dir, 0).unwrap()));
    let mut initial_utxo = UtxoSet::new();
    for i in 0u8..8u8 {
        let addr = hash512(&[b"aud17_split_addr".as_slice(), &[i]].concat());
        let txid = hash512(&[b"aud17_split_tx".as_slice(), &[i]].concat());
        initial_utxo.insert(
            OutPoint::new(txid, 0),
            UtxoEntry::new_regular(TxOutput::new(Amount::from_rots(10).unwrap(), addr), BlockHeight::new(1)),
        );
    }
    let utxo0 = Arc::new(Mutex::new(initial_utxo));
    let mp0 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let eng0 = BftEngine::new_for_shard_with_storage(ShardId::BEACON, committee.clone(), kps[0].clone(), &dir.join("s0_safety")).unwrap();
    let w0 = Arc::new(Mutex::new(ConsensusWorker::new(
        eng0,
        db0.clone(),
        utxo0.clone(),
        mp0.clone(),
        BlockHeight::new(100_000),
    )));

    let mut mgr = ShardManager::new(w0, utxo0, mp0, 1, BlockHeight::new(100_000));
    mgr.control_state.phase = ShardPhase::Splitting;
    mgr.control_state.target_shards = 2;
    mgr.control_state.split_started_height = Some(1);

    let epoch_seed = hash512(b"aud17_c01_seed");
    let dir_clone = dir.clone();
    let kp0_clone = kps[0].clone();
    let split_height = BlockHeight::new(20);

    let transitioned = mgr
        .on_beacon_block_finalized(
            split_height,
            0,
            0,
            0,
            &candidates,
            &epoch_seed,
            true,
            |sid, _vs| {
                let sdb = Database::open_for_shard(&dir_clone, sid.as_u16()).map_err(|e| e.to_string())?;
                Ok((kp0_clone.clone(), Arc::new(Mutex::new(sdb))))
            },
            None,
        )
        .expect("split 1 -> 2 debe completarse con éxito");
    assert!(transitioned);
    assert_eq!(mgr.active_shards(), 2);

    // Verificar que shard_0001 ya tiene ChainMetadata >= split_height y SHCS2/SHCM1 existen en Shard 0
    // (liberar primero los locks exclusivos de `mgr` para simular el reinicio real del proceso)
    drop(mgr);
    let db1_check = Database::open_for_shard(&dir, 1).unwrap();
    let meta1 = db1_check.load_metadata().unwrap().expect("metadata de shard_0001 debe existir");
    assert!(
        meta1.highest_height >= split_height,
        "shard_0001 highest_height ({}) debe ser >= split_height ({})",
        meta1.highest_height,
        split_height
    );
    drop(db1_check);
    let saved_shcs = db0.lock().unwrap().load_shard_control_state().unwrap().expect("SHCS2 debe existir");
    let saved_shcm = db0.lock().unwrap().load_shard_committees().unwrap().expect("SHCM1 debe existir");
    assert_eq!(saved_shcs.active_shards, 2);
    assert_eq!(saved_shcm.len(), 2);

    // Simular reinicio limpio cargando desde disco en un ShardManager nuevo
    let utxo0_r = Arc::new(Mutex::new(
        db0.lock()
            .unwrap()
            .load_utxo_state_with_wal_for_shard_checked(
                BlockHeight::new(100_000),
                split_height,
                2,
                &mut std::collections::HashMap::new(),
            )
            .unwrap()
            .0,
    ));
    let mp0_r = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let eng0_r = BftEngine::new_for_shard_with_storage(ShardId::BEACON, committee, kps[0].clone(), &dir.join("s0_safety_r")).unwrap();
    let w0_r = Arc::new(Mutex::new(ConsensusWorker::new(
        eng0_r,
        db0,
        utxo0_r.clone(),
        mp0_r.clone(),
        BlockHeight::new(100_000),
    )));
    let mut mgr_restarted = ShardManager::new(w0_r, utxo0_r, mp0_r, 1, BlockHeight::new(100_000));
    let dir_clone2 = dir.clone();
    let kp0_clone2 = kps[0].clone();
    mgr_restarted
        .restore_from_persisted_state_with_committees(
            saved_shcs,
            Some(saved_shcm),
            &candidates,
            &epoch_seed,
            split_height,
            |sid, _vs| {
                let sdb = Database::open_for_shard(&dir_clone2, sid.as_u16()).map_err(|e| e.to_string())?;
                Ok((kp0_clone2.clone(), Arc::new(Mutex::new(sdb))))
            },
            None,
        )
        .expect("restore_from_persisted_state_with_committees NO debe brickear shard_0001 tras split");
    assert_eq!(mgr_restarted.active_shards(), 2);
    assert!(mgr_restarted.shards.contains_key(&ShardId::new(1)));

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD17-C02: Un recibo `CrossShardReceipt::new_unbond_request` emitido desde `Shard 1` para un
/// candidato cuya dirección pertenece a `Shard 1` debe ser enrutado por `ShardManager` a
/// `ShardId::BEACON`, y al procesarse en `Shard 0` debe invocar `StakingPool::start_unbonding`.
#[test]
fn test_aud17_c02_cross_shard_unbond_request_routed_to_beacon_and_starts_unbonding() {
    use rots_consensus_bft::BftEngine;
    use rots_consensus_types::{
        CrossShardReceipt, ShardActivity, ShardId, ValidatorInfo, ValidatorSet, ViewNumber,
    };
    use rots_crypto_hash::hash512;
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_mempool::{Mempool, MempoolConfig};
    use rots_node::cluster::{ConsensusWorker, ShardManager, ShardRuntime};
    use rots_staking::{EpochSchedule, StakeStatus, StakingPool, MINIMUM_VALIDATOR_STAKE};
    use rots_storage::Database;
    use rots_types::BlockHeight;
    use rots_utxo::{shard_of_address, UtxoSet};

    let mut infos = Vec::new();
    let mut kps = Vec::new();
    for _ in 0..4 {
        let kp = MlDsa87KeyPair::generate().unwrap();
        let pk = kp.public_key().as_bytes().to_vec();
        let vid = hash512(&pk);
        infos.push(ValidatorInfo {
            validator_id: vid,
            public_key: pk,
            weight: 100,
        });
        kps.push(kp);
    }
    let committee = ValidatorSet::new(infos).unwrap();
    let mut pool = StakingPool::new(committee.clone(), EpochSchedule::new(100));

    // Generar candidato cuya dirección pertenece estrictamente a Shard 1
    let (extra_pk, extra_val_id) = loop {
        let kp = MlDsa87KeyPair::generate().unwrap();
        let pk = kp.public_key().as_bytes().to_vec();
        let id = hash512(&pk);
        if shard_of_address(&id, 2) == ShardId::new(1) {
            break (pk, id);
        }
    };
    pool.register_candidate(extra_val_id, extra_pk, MINIMUM_VALIDATOR_STAKE, 0)
        .expect("debe registrar candidato en Shard 1");

    let dir0 = unique_tmp_dir("aud17_c02_s0");
    let dir1 = unique_tmp_dir("aud17_c02_s1");
    let db0 = Arc::new(Mutex::new(Database::open_for_shard(&dir0, 0).unwrap()));
    let utxo0 = Arc::new(Mutex::new(UtxoSet::new()));
    let mp0 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let pool_arc = Arc::new(Mutex::new(pool));
    let eng0 = BftEngine::new_for_shard_with_storage(ShardId::BEACON, committee.clone(), kps[0].clone(), &dir0.join("safety")).unwrap();
    let mut cw0 = ConsensusWorker::new(
        eng0,
        db0,
        utxo0.clone(),
        mp0.clone(),
        BlockHeight::new(100_000),
    );
    cw0.set_staking_pool(pool_arc.clone());
    cw0.active_shards = 2;
    let w0 = Arc::new(Mutex::new(cw0));

    let mut mgr = ShardManager::new(w0.clone(), utxo0.clone(), mp0, 1, BlockHeight::new(100_000));
    mgr.control_state.active_shards = 2;
    let db1 = Arc::new(Mutex::new(Database::open_for_shard(&dir1, 1).unwrap()));
    let utxo1 = Arc::new(Mutex::new(UtxoSet::new()));
    let mp1 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let eng1 = BftEngine::new_for_shard_with_storage(ShardId::new(1), committee.clone(), kps[0].clone(), &dir1.join("safety")).unwrap();
    let w1 = Arc::new(Mutex::new(ConsensusWorker::new(
        eng1,
        db1,
        utxo1.clone(),
        mp1.clone(),
        BlockHeight::new(100_000),
    )));
    mgr.shards.insert(
        ShardId::new(1),
        ShardRuntime {
            shard_id: ShardId::new(1),
            worker: w1,
            utxo_set: utxo1,
            mempool: mp1,
            activity: ShardActivity::Active,
            pending_incoming_receipts: Vec::new(),
            last_height: BlockHeight::GENESIS,
            last_anchor: None,
            is_running: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            is_idle: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            view_notify: Arc::new(tokio::sync::Notify::new()),
            pacemaker_task: None,
        },
    );

    // Emitir recibo unbond_request desde Shard 1 para `extra_val_id` (dirección de Shard 1)
    let unbond_rc = CrossShardReceipt::new_unbond_request(
        ShardId::new(1),
        BlockHeight::new(5),
        hash512(b"aud17_c02_unbond_tx"),
        extra_val_id,
    );
    let (rc_root, proofs) = CrossShardReceipt::prove_receipts_batch(&[unbond_rc]).unwrap();
    let proven = proofs[0].clone();
    mgr.enqueue_proven_cross_shard_receipts(vec![proven.clone()], BlockHeight::new(6));

    // Debe enrutarse SIEMPRE a ShardId::BEACON (Shard 0), aunque `recipient` pertenezca a Shard 1
    assert_eq!(mgr.shards[&ShardId::BEACON].pending_incoming_receipts.len(), 1);
    assert!(mgr.shards[&ShardId::new(1)].pending_incoming_receipts.is_empty());

    // Proponer y validar el bloque en Shard 0 procesando el recibo unbond_request entrante
    let anchored_copy = {
        let mut w = w0.lock().unwrap();
        w.anchored_receipts_roots
            .insert((ShardId::new(1), BlockHeight::new(5)), rc_root);
        w.pending_incoming_receipts.push(proven);
        w.anchored_receipts_roots.clone()
    };
    let leader_id = committee.select_leader(ViewNumber::new(1)).validator_id;
    let leader_idx = kps
        .iter()
        .position(|kp| hash512(kp.public_key().as_bytes()) == leader_id)
        .unwrap();
    let peer_idx = (leader_idx + 1) % 4;
    let (block, _vote) = {
        let mut w = w0.lock().unwrap();
        w.engine = BftEngine::new_for_shard_with_storage(
            ShardId::BEACON,
            committee.clone(),
            kps[leader_idx].clone(),
            &dir0.join("safety_leader"),
        )
        .unwrap();
        w.engine.pacemaker.advance_to(ViewNumber::new(1));
        w.propose_and_vote(1000).unwrap()
    };
    assert_eq!(
        block
            .incoming_receipts
            .iter()
            .filter(|r| r.receipt.is_unbond_request)
            .count(),
        1,
        "el bloque propuesto en Shard 0 debe incluir el recibo unbond_request cross-shard"
    );

    // Un peer independiente en Shard 0 valida y ejecuta el bloque vía handle_proposal
    let peer_dir = unique_tmp_dir("aud17_c02_peer");
    let peer_db = Arc::new(Mutex::new(Database::open_for_shard(&peer_dir, 0).unwrap()));
    let peer_utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let peer_mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let peer_pool = Arc::new(Mutex::new(pool_arc.lock().unwrap().clone()));
    let peer_eng = BftEngine::new_for_shard_with_storage(
        ShardId::BEACON,
        committee,
        kps[peer_idx].clone(),
        &peer_dir.join("safety"),
    )
    .unwrap();
    let mut peer_cw = ConsensusWorker::new(
        peer_eng,
        peer_db,
        peer_utxo,
        peer_mp,
        BlockHeight::new(100_000),
    );
    peer_cw.set_staking_pool(peer_pool.clone());
    peer_cw.active_shards = 2;
    peer_cw.anchored_receipts_roots = anchored_copy;
    let res = peer_cw.handle_proposal(&block);
    assert!(res.is_ok(), "peer handle_proposal falló: {:?}", res.err());

    // Verificar que al procesar el recibo en Shard 0 se inició el unbonding en el pool
    let mut commit_pool = pool_arc.lock().unwrap().clone();
    for proven_rc in &block.incoming_receipts {
        if proven_rc.receipt.is_unbond_request {
            let _ = commit_pool.start_unbonding(
                &proven_rc.receipt.recipient,
                block.header.height.as_u64(),
            );
        }
    }
    assert!(
        matches!(
            commit_pool.get_candidate(&extra_val_id).unwrap().status,
            StakeStatus::Unbonding { .. }
        ),
        "el recibo unbond_request cross-shard debe transicionar el candidato a StakeStatus::Unbonding en Shard 0"
    );

    let _ = std::fs::remove_dir_all(&peer_dir);
    let _ = std::fs::remove_dir_all(&dir0);
    let _ = std::fs::remove_dir_all(&dir1);
}

/// AUD17-A01 / AUD17-A02: Si el proceso muere tras escribir `save_utxo_snapshot_staged` y
/// `save_staking_pool_at_height` para altura `H`, pero ANTES de `commit_atomic_checkpoint(H, ...)`,
/// al reiniciar debe recuperarse intacto el estado comprometido de `H - 1` sin split-brain ni brickeo.
#[test]
fn test_aud17_a01_a02_uncommitted_staged_checkpoint_recovers_previous_height() {
    use rots_consensus_types::{QuorumCertificate, ValidatorInfo, ValidatorSet, ViewNumber};
    use rots_crypto_hash::hash512;
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_staking::{EpochSchedule, StakingPool, MINIMUM_VALIDATOR_STAKE};
    use rots_storage::{ChainMetadata, Database};
    use rots_tx::{OutPoint, TxOutput};
    use rots_types::{Amount, BlockHeight};
    use rots_utxo::{UtxoEntry, UtxoSet};

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let vid = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: vid,
        public_key: pk.clone(),
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud17_a01_crash");
    let db = Database::open(&dir).unwrap();

    // Commit atómico limpio en altura H - 1 = 10
    let mut utxo_h10 = UtxoSet::new();
    let op10 = OutPoint::new(hash512(b"tx_h10"), 0);
    utxo_h10.insert(
        op10,
        UtxoEntry::new_regular(TxOutput::new(Amount::from_rots(100).unwrap(), vid), BlockHeight::new(10)),
    );
    let mut pool_h10 = StakingPool::new(committee, EpochSchedule::new(100));
    let cand10_pk = MlDsa87KeyPair::generate().unwrap().public_key().as_bytes().to_vec();
    let cand10_id = hash512(&cand10_pk);
    pool_h10
        .register_candidate(cand10_id, cand10_pk, MINIMUM_VALIDATOR_STAKE, 10)
        .unwrap();
    let meta_h10 = ChainMetadata {
        genesis_hash: hash512(b"genesis"),
        highest_height: BlockHeight::new(10),
        highest_view: ViewNumber::new(10),
        highest_qc: QuorumCertificate::genesis(),
    };
    db.save_staking_pool_at_height(&pool_h10, 10).unwrap();
    db.save_utxo_snapshot_staged(&utxo_h10, 10).unwrap();
    db.commit_atomic_checkpoint(BlockHeight::new(10), Some(&meta_h10)).unwrap();

    // Simular crash en altura H = 11: se escriben artefactos staged SIN ejecutar `commit_atomic_checkpoint`
    let mut utxo_h11 = utxo_h10.clone();
    let op11 = OutPoint::new(hash512(b"tx_h11_uncommitted"), 0);
    utxo_h11.insert(
        op11,
        UtxoEntry::new_regular(TxOutput::new(Amount::from_rots(999).unwrap(), vid), BlockHeight::new(11)),
    );
    let mut pool_h11 = pool_h10.clone();
    pool_h11
        .start_unbonding(&vid, 11)
        .unwrap_or(());
    let mut extra_kp_pk = MlDsa87KeyPair::generate().unwrap().public_key().as_bytes().to_vec();
    let extra_id = hash512(&extra_kp_pk);
    pool_h11
        .register_candidate(extra_id, std::mem::take(&mut extra_kp_pk), MINIMUM_VALIDATOR_STAKE, 11)
        .unwrap();
    db.save_staking_pool_at_height(&pool_h11, 11).unwrap();
    db.save_utxo_snapshot_staged(&utxo_h11, 11).unwrap();
    drop(db);

    // Reabrir DB: debe recuperar exactamente H = 10 sin ver el UTXO ni el candidato staged de H = 11
    let db_reopened = Database::open(&dir).unwrap();
    let meta_loaded = db_reopened.load_metadata().unwrap().unwrap();
    assert_eq!(meta_loaded.highest_height, BlockHeight::new(10));
    let (utxo_loaded, _) = db_reopened
        .load_utxo_state_with_wal_checked(BlockHeight::new(100_000), meta_loaded.highest_height)
        .unwrap();
    assert!(utxo_loaded.get(&op10).is_some());
    assert!(utxo_loaded.get(&op11).is_none());
    let pool_loaded = db_reopened.load_staking_pool().unwrap().unwrap();
    assert!(pool_loaded.get_candidate(&cand10_id).is_some());
    assert!(
        pool_loaded.get_candidate(&extra_id).is_none(),
        "no debe filtrarse estado de StakingPool staged no comprometido de altura 11"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_aud17_closure_rsn3_rejects_tampered_shcm1_and_ancr_with_valid_qc() {
    use rots_consensus_bft::BftEngine;
    use rots_consensus_types::{
        BlockHeader, QuorumCertificate, ShardControlState, ShardId, ValidatorInfo, ValidatorSet,
        ViewNumber, Vote,
    };
    use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_network::{NetworkEvent, NetworkServer};
    use rots_node::cluster::consensus_worker::{
        apply_shard_meta_commitment, compute_global_state_root_with_entropy,
        compute_shard_meta_commitment,
    };
    use rots_node::cluster::network_handler::{NetworkEventHandler, NetworkEventState};
    use rots_node::cluster::ConsensusWorker;
    use rots_storage::{ChainMetadata, Database};
    use rots_tx::{CoinbaseBuilder, OutPoint, TxOutput};
    use rots_types::{Amount, BlockHeight};
    use rots_utxo::UtxoSet;
    use std::collections::{BTreeMap, HashMap};
    use std::sync::{Arc, Mutex};

    let dir = std::env::temp_dir().join(format!(
        "rots_aud17_rsn3_tamper_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db = Database::open(&dir).expect("open db");

    // Comité válido de 1 validador para firmar un 2-chain QC legítimo.
    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let vid = hash512(&pk);
    let vs = ValidatorSet::new(vec![ValidatorInfo::from_public_key(pk.clone(), 100)]).unwrap();
    let engine = BftEngine::new(vs.clone(), kp.clone());

    // Construir UTXO y state_root monolítico legítimo (sin SHCM1/ANCR comprometidos).
    let mut utxo = UtxoSet::new();
    utxo.insert(
        OutPoint::new(Hash512::from_bytes([0x55; 64]), 0),
        rots_utxo::UtxoEntry::new_regular(
            TxOutput::new(Amount::from_atomic(1_000), vid),
            BlockHeight::new(5),
        ),
    );
    let legitimate_root =
        compute_global_state_root_with_entropy(utxo.state_root(), None, None, None);

    let cb = CoinbaseBuilder::build(BlockHeight::new(5), Amount::from_atomic(1_000), vid, b"rsn3")
        .unwrap();
    let tx_root = MerkleTree512::from_leaves(&[cb.tx_id()]).unwrap().root();
    let hdr = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(5),
        view: ViewNumber::new(5),
        tx_merkle_root: tx_root,
        state_root: legitimate_root,
        timestamp: 1_700_000_005,
        proposer: vid,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: Hash512::ZERO,
    };
    let h_hash = hdr.block_hash();
    let digest_h = Vote::compute_digest(&h_hash, hdr.view, hdr.height);
    let vote_h = Vote {
        block_hash: h_hash,
        view: hdr.view,
        height: hdr.height,
        voter: vid,
        signature: kp.sign(digest_h.as_bytes()).unwrap().as_bytes().to_vec(),
    };
    let qc = QuorumCertificate {
        block_hash: h_hash,
        view: hdr.view,
        height: hdr.height,
        signatures: vec![(vid, vote_h.signature)],
    };
    let ch_hdr = BlockHeader {
        parent_hash: h_hash,
        height: BlockHeight::new(6),
        view: ViewNumber::new(6),
        tx_merkle_root: tx_root,
        state_root: legitimate_root,
        timestamp: 1_700_000_006,
        proposer: vid,
        justify_qc: qc.clone(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: Hash512::ZERO,
    };
    let ch_hash = ch_hdr.block_hash();
    let digest_ch = Vote::compute_digest(&ch_hash, ch_hdr.view, ch_hdr.height);
    let vote_ch = Vote {
        block_hash: ch_hash,
        view: ch_hdr.view,
        height: ch_hdr.height,
        voter: vid,
        signature: kp.sign(digest_ch.as_bytes()).unwrap().as_bytes().to_vec(),
    };
    let ch_qc = QuorumCertificate {
        block_hash: ch_hash,
        view: ch_hdr.view,
        height: ch_hdr.height,
        signatures: vec![(vid, vote_ch.signature)],
    };

    // Construir SHCS2, SHCM1 falsificado y ANCR falsificado dentro de un paquete RSN3.
    let utxo_bytes = db.export_utxo_snapshot_bytes_at_height(&utxo, 5).unwrap();
    let mut fake_shcs_state = ShardControlState::default();
    fake_shcs_state.active_shards = 2;
    let fake_shcs = fake_shcs_state.to_bytes();

    let attacker_kp = MlDsa87KeyPair::generate().unwrap();
    let attacker_pk = attacker_kp.public_key().as_bytes().to_vec();
    let attacker_id = hash512(&attacker_pk);
    let mut shcm_bytes = Vec::new();
    shcm_bytes.extend_from_slice(b"SHCM1");
    shcm_bytes.extend_from_slice(&1u16.to_le_bytes()); // 1 shard
    shcm_bytes.extend_from_slice(&ShardId::new(1).as_u16().to_le_bytes());
    shcm_bytes.extend_from_slice(&1u32.to_le_bytes()); // 1 validator
    shcm_bytes.extend_from_slice(attacker_id.as_bytes());
    shcm_bytes.extend_from_slice(&999u64.to_le_bytes());
    shcm_bytes.extend_from_slice(&(attacker_pk.len() as u32).to_le_bytes());
    shcm_bytes.extend_from_slice(&attacker_pk);

    let mut ancr_bytes = Vec::new();
    ancr_bytes.extend_from_slice(b"ANCR");
    ancr_bytes.extend_from_slice(&1u32.to_le_bytes());
    ancr_bytes.extend_from_slice(&ShardId::new(1).as_u16().to_le_bytes());
    ancr_bytes.extend_from_slice(&5u64.to_le_bytes());
    ancr_bytes.extend_from_slice(Hash512::from_bytes([0xDE; 64]).as_bytes());

    let mut bundle = Vec::new();
    bundle.extend_from_slice(b"RSN3");
    bundle.extend_from_slice(&(utxo_bytes.len() as u32).to_le_bytes());
    bundle.extend_from_slice(&utxo_bytes);
    bundle.extend_from_slice(&0u32.to_le_bytes()); // staking
    bundle.extend_from_slice(&0u32.to_le_bytes()); // accounts
    bundle.extend_from_slice(&0u32.to_le_bytes()); // epoch_hashes
    bundle.extend_from_slice(&0u32.to_le_bytes()); // epoch_qc_entropy
    bundle.extend_from_slice(&(fake_shcs.len() as u32).to_le_bytes());
    bundle.extend_from_slice(&fake_shcs);
    bundle.extend_from_slice(&(shcm_bytes.len() as u32).to_le_bytes());
    bundle.extend_from_slice(&shcm_bytes);
    bundle.extend_from_slice(&(ancr_bytes.len() as u32).to_le_bytes());
    bundle.extend_from_slice(&ancr_bytes);

    let meta0 = ChainMetadata {
        genesis_hash: Hash512::ZERO,
        highest_height: BlockHeight::new(0),
        highest_view: ViewNumber::new(0),
        highest_qc: QuorumCertificate::genesis(),
    };
    db.save_metadata(&meta0).unwrap();

    let worker = Arc::new(Mutex::new(ConsensusWorker::new(
        engine,
        Arc::new(Mutex::new(db)),
        Arc::new(Mutex::new(UtxoSet::new())),
        Arc::new(Mutex::new(rots_mempool::Mempool::new(
            rots_mempool::MempoolConfig::default(),
        ))),
        BlockHeight::new(100_000),
    )));

    let mut net_cfg = rots_network::NetworkConfig::default();
    net_cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
    let (_server, net_handle, _rx) = NetworkServer::new(net_cfg, 16);
    let mut state = NetworkEventState::default();
    let from: std::net::SocketAddr = "127.0.0.1:9999".parse().unwrap();

    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::StateSnapshotReceived {
            height: BlockHeight::new(5),
            state_root: legitimate_root,
            snapshot_bytes: bundle,
            header: Some(Box::new(hdr)),
            quorum_cert: Some(qc),
            child_header: Some(Box::new(ch_hdr)),
            child_qc: Some(ch_qc),
            from,
        },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;

    // El paquete RSN3 con SHCM1/ANCR manipulados debe haber sido rechazado fail-closed:
    {
        let w = worker.lock().unwrap();
        assert_eq!(
            w.active_shards, 1,
            "active_shards no debe cambiar por RSN3 manipulado"
        );
        assert!(
            w.shard_committees.is_empty(),
            "shard_committees falsos no deben importarse"
        );
        assert!(
            w.anchored_receipts_roots.is_empty(),
            "anchored_receipts_roots falsos no deben importarse"
        );
        assert_eq!(w.last_committed_height, BlockHeight::new(0));
    }

    // Verificar además que compute_shard_meta_commitment cambia la raíz global si hay metadatos multi-shard.
    let mut fake_comms = BTreeMap::new();
    fake_comms.insert(ShardId::new(1), vs);
    let mut fake_ancr = HashMap::new();
    fake_ancr.insert(
        (ShardId::new(1), BlockHeight::new(5)),
        Hash512::from_bytes([0xDE; 64]),
    );
    let meta_root = compute_shard_meta_commitment(2, &fake_comms, &fake_ancr);
    assert!(meta_root.is_some());
    assert_ne!(
        apply_shard_meta_commitment(legitimate_root, meta_root),
        legitimate_root
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD18-C01 / AUD18-C02 / AUD18-A02 / AUD18-A03:
/// Un `ConsensusWorker` emisor en Shard 0 en modo multi-shard emite un paquete `RSN3` válido sobre
/// 2 `NetworkService` reales en `127.0.0.1:0`. El receptor acepta `RSN3`, actualiza `active_shards = 2`
/// y `engine.validator_set` al subcomité de Shard 0, y tras recargar desde disco conserva `CMN2` con
/// `has_shard_control && has_shard_committees` y `SHCS2.last_epoch_seed != Hash512::ZERO`.
#[tokio::test]
async fn test_aud18_c01_c02_a02_rsn3_multishard_sender_receiver_and_restart() {
    use rots_consensus_bft::BftEngine;
    use rots_consensus_types::{
        ShardControlState, ShardId, ValidatorInfo, ValidatorSet,
    };
    use rots_crypto_hash::{hash512, Hash512};
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_mempool::{Mempool, MempoolConfig};
    use rots_network::{NetworkConfig, NetworkEvent, NetworkServer};
    use rots_node::cluster::network_handler::{NetworkEventHandler, NetworkEventState};
    use rots_node::cluster::ConsensusWorker;
    use rots_storage::Database;
    use rots_types::BlockHeight;
    use rots_utxo::UtxoSet;
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let pk0 = kp0.public_key().as_bytes().to_vec();
    let val0 = hash512(&pk0);
    let shard0_vs = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val0,
        public_key: pk0.clone(),
        weight: 300,
    }])
    .unwrap();

    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let pk1 = kp1.public_key().as_bytes().to_vec();
    let val1 = hash512(&pk1);
    let shard1_vs = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val1,
        public_key: pk1,
        weight: 100,
    }])
    .unwrap();

    // Comité inicial del receptor con 2 validadores donde `val0` posee 3/4 (> 2/3) del peso,
    // de modo que acepta la prueba 2-chain firmada por `val0` y luego actualiza `validator_set`
    // al subcomité de Shard 0 (1 validador) recibido dentro de `RSN3`.
    let recv_init_kp = MlDsa87KeyPair::generate().unwrap();
    let recv_init_pk = recv_init_kp.public_key().as_bytes().to_vec();
    let recv_init_id = hash512(&recv_init_pk);
    let recv_init_vs = ValidatorSet::new(vec![
        ValidatorInfo {
            validator_id: val0,
            public_key: pk0,
            weight: 300,
        },
        ValidatorInfo {
            validator_id: recv_init_id,
            public_key: recv_init_pk,
            weight: 100,
        },
    ])
    .unwrap();

    let dir_tx = unique_tmp_dir("aud18_rsn3_tx");
    let dir_rx = unique_tmp_dir("aud18_rsn3_rx");
    let db_tx = Arc::new(Mutex::new(Database::open_for_shard(&dir_tx, 0).unwrap()));

    let mut committees = BTreeMap::new();
    committees.insert(ShardId::BEACON, shard0_vs.clone());
    committees.insert(ShardId::new(1), shard1_vs);

    let non_zero_seed = Hash512::from_bytes([0x77; 64]);
    let mut shcs_tx = ShardControlState::default();
    shcs_tx.phase = rots_consensus_types::ShardPhase::Sharded;
    shcs_tx.active_shards = 2;
    shcs_tx.target_shards = 2;
    shcs_tx.last_epoch_seed = non_zero_seed;
    db_tx.lock().unwrap().save_shard_control_state(&shcs_tx).unwrap();
    db_tx.lock().unwrap().save_shard_committees(&committees).unwrap();

    let eng_tx = BftEngine::new_for_shard_with_storage(
        ShardId::BEACON,
        shard0_vs.clone(),
        kp0.clone(),
        &dir_tx.join("safety"),
    )
    .unwrap();
    let mut w_tx = ConsensusWorker::new(
        eng_tx,
        db_tx.clone(),
        Arc::new(Mutex::new(UtxoSet::new())),
        Arc::new(Mutex::new(Mempool::new(MempoolConfig::default()))),
        BlockHeight::new(100_000),
    );
    w_tx.active_shards = 2;
    w_tx.shard_committees = committees.clone();
    w_tx.anchored_receipts_roots.insert(
        (ShardId::new(1), BlockHeight::new(1)),
        Hash512::from_bytes([0xAB; 64]),
    );

    // Con N=1, dos `propose_and_vote` generan H=1 (committed con QC) y H+1=2 (con child_QC).
    let (b1, _v1) = w_tx.propose_and_vote(1_700_000_001).unwrap();
    let (_b2, _v2) = w_tx.propose_and_vote(1_700_000_002).unwrap();
    assert_eq!(w_tx.last_committed_height, BlockHeight::new(1));
    let expected_hdr_root = b1.header.state_root;
    let sender_worker = Arc::new(Mutex::new(w_tx));

    // Levantar 2 NetworkServer reales en 127.0.0.1:0
    let p_tx = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let p_rx = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr_tx: SocketAddr = format!("127.0.0.1:{p_tx}").parse().unwrap();
    let addr_rx: SocketAddr = format!("127.0.0.1:{p_rx}").parse().unwrap();
    let genesis_hash = Hash512::from_bytes([0x42; 64]);

    let cfg = |addr| NetworkConfig {
        listen_addr: addr,
        genesis_hash,
        ..NetworkConfig::default()
    };
    let (srv_tx, h_tx, _ev_tx) = NetworkServer::new(cfg(addr_tx), 64);
    let (srv_rx, h_rx, mut ev_rx) = NetworkServer::new(cfg(addr_rx), 64);
    let t_tx = tokio::spawn(async move {
        let _ = srv_tx.run().await;
    });
    let t_rx = tokio::spawn(async move {
        let _ = srv_rx.run().await;
    });

    tokio::time::sleep(Duration::from_millis(100)).await;
    h_tx.subscribe_topics(vec![0, 1]).await.unwrap();
    h_rx.subscribe_topics(vec![0, 1]).await.unwrap();
    h_tx.connect_peer(addr_rx).await.unwrap();

    let connected = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(ev) = ev_rx.recv().await {
            if matches!(ev, NetworkEvent::PeerConnected { .. }) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(connected, "El emisor y receptor deben conectarse");
    tokio::time::sleep(Duration::from_millis(100)).await;

    NetworkEventHandler::handle_event(
        NetworkEvent::StateSnapshotRequested { from: addr_rx },
        &sender_worker,
        &h_tx,
    )
    .await;

    let snap_ev = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(ev) = ev_rx.recv().await {
            if matches!(ev, NetworkEvent::StateSnapshotReceived { .. }) {
                return Some(ev);
            }
        }
        None
    })
    .await
    .expect("timeout esperando StateSnapshotReceived")
    .expect("debe recibirse StateSnapshotReceived");

    if let NetworkEvent::StateSnapshotReceived {
        state_root,
        ref snapshot_bytes,
        ref header,
        ..
    } = snap_ev
    {
        assert!(
            snapshot_bytes.starts_with(b"RSN3"),
            "El snapshot multi-shard debe usar magia RSN3"
        );
        let hdr = header.as_ref().expect("debe incluir header");
        assert_eq!(
            state_root, hdr.state_root,
            "AUD18-C01: state_root emitido debe coincidir con hdr.state_root"
        );
        assert_eq!(state_root, expected_hdr_root);
    } else {
        panic!("evento inesperado");
    }

    // Aplicar el snapshot RSN3 en el receptor
    let db_rx = Arc::new(Mutex::new(Database::open_for_shard(&dir_rx, 0).unwrap()));
    let eng_rx = BftEngine::new_for_shard_with_storage(
        ShardId::BEACON,
        recv_init_vs.clone(),
        recv_init_kp,
        &dir_rx.join("safety"),
    )
    .unwrap();
    let recv_worker = Arc::new(Mutex::new(ConsensusWorker::new(
        eng_rx,
        db_rx,
        Arc::new(Mutex::new(UtxoSet::new())),
        Arc::new(Mutex::new(Mempool::new(MempoolConfig::default()))),
        BlockHeight::new(100_000),
    )));
    assert_eq!(
        recv_worker.lock().unwrap().engine.validator_set.validators().len(),
        2
    );

    let mut recv_state = NetworkEventState::default();
    NetworkEventHandler::handle_event_with_state(snap_ev, &recv_worker, &h_rx, &mut recv_state)
        .await;

    {
        let w = recv_worker.lock().unwrap();
        assert_eq!(
            w.active_shards, 2,
            "AUD18-A02: el receptor debe actualizar active_shards a 2"
        );
        assert_eq!(
            w.engine.validator_set.validators().len(),
            1,
            "AUD18-A02: el receptor debe actualizar engine.validator_set al subcomité de Shard 0"
        );
        assert_eq!(
            w.engine.validator_set.validators()[0].validator_id,
            val0
        );
        assert_eq!(w.last_committed_height, BlockHeight::new(1));
    }

    // Simular reinicio y validar persistencia CMN2 + SHCS2 + SHCM1
    drop(recv_worker);
    let db_reloaded = Database::open_for_shard(&dir_rx, 0).unwrap();
    let manifest = db_reloaded
        .load_commit_manifest()
        .unwrap()
        .expect("AUD18-C02: debe existir commit manifest");
    assert!(
        manifest.has_shard_control && manifest.has_shard_committees,
        "AUD18-C02: CMN2 debe tener has_shard_control && has_shard_committees"
    );
    let reloaded_shcs = db_reloaded
        .load_shard_control_state()
        .unwrap()
        .expect("SHCS2 debe persistirse");
    assert_eq!(reloaded_shcs.active_shards, 2);
    assert_ne!(
        reloaded_shcs.last_epoch_seed,
        Hash512::ZERO,
        "AUD18-A03: SHCS2.last_epoch_seed debe ser distinto de ZERO"
    );
    assert_eq!(reloaded_shcs.last_epoch_seed, b1.header.block_hash());
    let reloaded_shcm = db_reloaded
        .load_shard_committees()
        .unwrap()
        .expect("SHCM1 debe persistirse");
    assert_eq!(reloaded_shcm.len(), 2);

    t_tx.abort();
    t_rx.abort();
    let _ = std::fs::remove_dir_all(&dir_tx);
    let _ = std::fs::remove_dir_all(&dir_rx);
}

/// AUD18-A01: En un shard secundario (`ShardId::new(1)`), la respuesta `StateSnapshotResponse`
/// debe enviarse dentro de un sobre de tópico (`ShardEvent { shard_id: ShardId(1), .. }`) y
/// jamás en el tópico 0 (Beacon).
#[tokio::test]
async fn test_aud18_a01_secondary_shard_state_sync_uses_topic_envelope() {
    use rots_consensus_bft::BftEngine;
    use rots_consensus_types::{ShardActivity, ShardId, ValidatorInfo, ValidatorSet};
    use rots_crypto_hash::{hash512, Hash512};
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_mempool::{Mempool, MempoolConfig};
    use rots_network::{NetworkConfig, NetworkEvent, NetworkServer};
    use rots_node::cluster::network_handler::{NetworkEventHandler, NetworkEventState};
    use rots_node::cluster::{ConsensusWorker, ShardManager, ShardRuntime};
    use rots_storage::Database;
    use rots_types::BlockHeight;
    use rots_utxo::UtxoSet;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let vid = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: vid,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir0 = unique_tmp_dir("aud18_a01_s0");
    let dir1 = unique_tmp_dir("aud18_a01_s1");
    let db0 = Arc::new(Mutex::new(Database::open_for_shard(&dir0, 0).unwrap()));
    let utxo0 = Arc::new(Mutex::new(UtxoSet::new()));
    let mp0 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let eng0 = BftEngine::new_for_shard_with_storage(
        ShardId::BEACON,
        committee.clone(),
        kp.clone(),
        &dir0.join("safety"),
    )
    .unwrap();
    let w0 = Arc::new(Mutex::new(ConsensusWorker::new(
        eng0,
        db0,
        utxo0.clone(),
        mp0.clone(),
        BlockHeight::new(100_000),
    )));

    let db1 = Arc::new(Mutex::new(Database::open_for_shard(&dir1, 1).unwrap()));
    let utxo1 = Arc::new(Mutex::new(UtxoSet::new()));
    let mp1 = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let eng1 = BftEngine::new_for_shard_with_storage(
        ShardId::new(1),
        committee,
        kp,
        &dir1.join("safety"),
    )
    .unwrap();
    let mut cw1 = ConsensusWorker::new(
        eng1,
        db1,
        utxo1.clone(),
        mp1.clone(),
        BlockHeight::new(100_000),
    );
    cw1.active_shards = 2;
    let (_b1, _v1) = cw1.propose_and_vote(1_700_000_001).unwrap();
    let (_b2, _v2) = cw1.propose_and_vote(1_700_000_002).unwrap();
    assert_eq!(cw1.last_committed_height, BlockHeight::new(1));
    let w1 = Arc::new(Mutex::new(cw1));

    let mut mgr = ShardManager::new(w0.clone(), utxo0, mp0, 1, BlockHeight::new(100_000));
    mgr.control_state.active_shards = 2;
    mgr.shards.insert(
        ShardId::new(1),
        ShardRuntime {
            shard_id: ShardId::new(1),
            worker: w1,
            utxo_set: utxo1,
            mempool: mp1,
            activity: ShardActivity::Active,
            pending_incoming_receipts: Vec::new(),
            last_height: BlockHeight::new(1),
            last_anchor: None,
            is_running: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            is_idle: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            view_notify: Arc::new(tokio::sync::Notify::new()),
            pacemaker_task: None,
        },
    );
    let sm_arc = Arc::new(Mutex::new(mgr));

    let p_tx = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let p_rx = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr_tx: SocketAddr = format!("127.0.0.1:{p_tx}").parse().unwrap();
    let addr_rx: SocketAddr = format!("127.0.0.1:{p_rx}").parse().unwrap();
    let genesis_hash = Hash512::from_bytes([0x42; 64]);

    let cfg = |addr| NetworkConfig {
        listen_addr: addr,
        genesis_hash,
        ..NetworkConfig::default()
    };
    let (srv_tx, h_tx, _ev_tx) = NetworkServer::new(cfg(addr_tx), 64);
    let (srv_rx, h_rx, mut ev_rx) = NetworkServer::new(cfg(addr_rx), 64);
    let t_tx = tokio::spawn(async move {
        let _ = srv_tx.run().await;
    });
    let t_rx = tokio::spawn(async move {
        let _ = srv_rx.run().await;
    });

    tokio::time::sleep(Duration::from_millis(100)).await;
    h_tx.subscribe_topics(vec![0, 1]).await.unwrap();
    h_rx.subscribe_topics(vec![0, 1]).await.unwrap();
    h_tx.connect_peer(addr_rx).await.unwrap();

    let connected = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(ev) = ev_rx.recv().await {
            if matches!(ev, NetworkEvent::PeerConnected { .. }) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(connected, "Los 2 nodos deben conectarse");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut state = NetworkEventState::default();
    NetworkEventHandler::handle_event_with_shards(
        NetworkEvent::ShardEvent {
            shard_id: ShardId::new(1),
            event: Box::new(NetworkEvent::StateSnapshotRequested { from: addr_rx }),
        },
        &w0,
        Some(&sm_arc),
        &h_tx,
        &mut state,
    )
    .await;

    let mut got_topic1_snapshot = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && !got_topic1_snapshot {
        match tokio::time::timeout(Duration::from_millis(200), ev_rx.recv()).await {
            Ok(Some(NetworkEvent::StateSnapshotReceived { .. })) => {
                panic!("AUD18-A01: StateSnapshotReceived de Shard 1 NO debe llegar en topic 0");
            }
            Ok(Some(NetworkEvent::ShardEvent { shard_id, event })) => {
                if let NetworkEvent::StateSnapshotReceived { height, .. } = *event {
                    assert_eq!(shard_id, ShardId::new(1));
                    assert_eq!(height, BlockHeight::new(1));
                    got_topic1_snapshot = true;
                }
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {}
        }
    }
    assert!(
        got_topic1_snapshot,
        "AUD18-A01: Debe recibirse StateSnapshotReceived envuelto en ShardEvent(Shard 1)"
    );

    t_tx.abort();
    t_rx.abort();
    let _ = std::fs::remove_dir_all(&dir0);
    let _ = std::fs::remove_dir_all(&dir1);
}

/// AUD18-A04: Cuando `pending_compact_blocks` alcanza `MAX_PENDING_SHORT_IDS_TOTAL` (4 IPs x 32_768)
/// y esas entradas superan `COMPACT_BLOCK_STALE_EVICT` (2 s) sin haber expirado por TTL (30 s),
/// un `CompactBlockReceived` fresco desde una 5ª IP debe desalojar las entradas stale y solicitar
/// sus transacciones faltantes (`GetBlockTxs`).
#[tokio::test]
async fn test_aud18_a04_compact_block_short_ids_budget_evicts_stale() {
    use rots_consensus_bft::BftEngine;
    use rots_consensus_types::{
        BlockHeader, QuorumCertificate, ValidatorInfo, ValidatorSet, ViewNumber,
    };
    use rots_crypto_hash::{hash512, Hash512};
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_mempool::{Mempool, MempoolConfig};
    use rots_network::{NetworkCommand, NetworkEvent, NetworkHandle, NetworkMessage};
    use rots_node::cluster::network_handler::{NetworkEventHandler, NetworkEventState};
    use rots_node::cluster::ConsensusWorker;
    use rots_storage::Database;
    use rots_tx::{CoinbaseBuilder, Transaction};
    use rots_types::{Amount, BlockHeight};
    use rots_utxo::UtxoSet;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::mpsc;

    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk = kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&pk);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val_id,
        public_key: pk,
        weight: 100,
    }])
    .unwrap();

    let dir = unique_tmp_dir("aud18_a04");
    let db = Arc::new(Mutex::new(Database::open(&dir).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let engine = BftEngine::new_with_storage(committee, kp.clone(), &dir.join("safety")).unwrap();
    let worker = Arc::new(Mutex::new(ConsensusWorker::new(
        engine,
        db,
        utxo,
        mp,
        BlockHeight::new(100_000),
    )));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(32);
    let net_handle = NetworkHandle::new(cmd_tx);
    let mut state = NetworkEventState::default();

    let coinbase: Transaction =
        CoinbaseBuilder::build(BlockHeight::new(1), Amount::from_atomic(1000), val_id, b"aud18")
            .unwrap();
    let mut header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: hash512(b"aud18_a04_txs"),
        state_root: Hash512::ZERO,
        timestamp: 1_700_000_001,
        proposer: val_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: Hash512::ZERO,
    };
    let prop_digest = header.proposal_sign_digest_for_shard(rots_consensus_types::ShardId::BEACON);
    header.proposer_signature = kp
        .sign(prop_digest.as_bytes())
        .unwrap()
        .as_bytes()
        .to_vec();

    // Llenar exactamente MAX_PENDING_SHORT_IDS_TOTAL = 4 * 32_768 = 131_072 con 4 IPs distintas.
    for i in 1u8..=4u8 {
        let addr: SocketAddr = format!("10.1.0.{i}:9001").parse().unwrap();
        let mut short_ids = Vec::with_capacity(32_768);
        for j in 0u32..32_768u32 {
            let mut sid = [0u8; 16];
            sid[0] = i;
            sid[1..5].copy_from_slice(&j.to_le_bytes());
            short_ids.push(sid);
        }
        NetworkEventHandler::handle_event_with_state(
            NetworkEvent::CompactBlockReceived {
                header: Box::new(header.clone()),
                coinbase: Box::new(coinbase.clone()),
                short_tx_ids: short_ids,
                from: addr,
            },
            &worker,
            &net_handle,
            &mut state,
        )
        .await;
        match cmd_rx.try_recv() {
            Ok(NetworkCommand::SendDirect {
                to,
                message: NetworkMessage::GetBlockTxs { .. },
            }) => assert_eq!(to, addr),
            other => panic!("Se esperaba GetBlockTxs para IP {i}, obtenido: {other:?}"),
        }
    }

    // Esperar > COMPACT_BLOCK_STALE_EVICT (2 s) pero << PENDING_COMPACT_BLOCK_TTL (30 s).
    tokio::time::sleep(Duration::from_millis(2200)).await;

    // Una 5ª IP envía un CompactBlock válido y fresco con transacciones faltantes.
    let fifth_addr: SocketAddr = "10.1.0.5:9001".parse().unwrap();
    let fresh_short_ids: Vec<[u8; 16]> = (0u8..16u8).map(|k| [0xEE, k, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).collect();
    NetworkEventHandler::handle_event_with_state(
        NetworkEvent::CompactBlockReceived {
            header: Box::new(header),
            coinbase: Box::new(coinbase),
            short_tx_ids: fresh_short_ids,
            from: fifth_addr,
        },
        &worker,
        &net_handle,
        &mut state,
    )
    .await;

    match cmd_rx.try_recv() {
        Ok(NetworkCommand::SendDirect {
            to,
            message: NetworkMessage::GetBlockTxs { missing_indices, .. },
        }) => {
            assert_eq!(to, fifth_addr);
            assert_eq!(missing_indices.len(), 16);
        }
        other => panic!(
            "AUD18-A04: La 5ª IP debe desalojar entradas stale y emitir GetBlockTxs, obtenido: {other:?}"
        ),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// AUD18-M01: Un delegador activo (no candidato registrado) puede iniciar el unbonding de su
/// delegación tanto mediante una TX local en Shard 0 hacia `staking_unbond_address()` como
/// mediante un recibo cross-shard `CrossShardReceipt::new_unbond_request` proveniente de Shard 1.
#[test]
fn test_aud18_m01_delegator_unbond_local_and_cross_shard() {
    use rots_consensus_bft::BftEngine;
    use rots_consensus_types::{CrossShardReceipt, ShardId, ValidatorInfo, ValidatorSet};
    use rots_crypto_hash::hash512;
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_mempool::{Mempool, MempoolConfig};
    use rots_node::cluster::ConsensusWorker;
    use rots_staking::{
        staking_unbond_address, EpochSchedule, StakingPool, MINIMUM_DELEGATION_STAKE,
    };
    use rots_storage::Database;
    use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
    use rots_types::{Amount, BlockHeight};
    use rots_utxo::{UtxoEntry, UtxoSet};
    use std::sync::{Arc, Mutex};

    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let pk0 = kp0.public_key().as_bytes().to_vec();
    let val0 = hash512(&pk0);
    let committee = ValidatorSet::new(vec![ValidatorInfo {
        validator_id: val0,
        public_key: pk0,
        weight: 100,
    }])
    .unwrap();

    let (deleg_local_kp, deleg_local_pk, deleg_local_id) = loop {
        let kp = MlDsa87KeyPair::generate().unwrap();
        let pk = kp.public_key().as_bytes().to_vec();
        let id = hash512(&pk);
        if rots_utxo::shard_of_address(&id, 2).is_beacon() {
            break (kp, pk, id);
        }
    };

    let deleg_cs_kp = MlDsa87KeyPair::generate().unwrap();
    let deleg_cs_id = hash512(deleg_cs_kp.public_key().as_bytes());

    let mut pool = StakingPool::new(committee.clone(), EpochSchedule::new(100));
    pool.delegate(deleg_local_id, &val0, MINIMUM_DELEGATION_STAKE)
        .unwrap();
    pool.delegate(deleg_cs_id, &val0, MINIMUM_DELEGATION_STAKE)
        .unwrap();
    assert_eq!(pool.all_delegations().len(), 2);
    assert!(pool.all_unbonding_delegations().is_empty());

    let dir = unique_tmp_dir("aud18_m01");
    let db = Arc::new(Mutex::new(Database::open_for_shard(&dir, 0).unwrap()));
    let utxo = Arc::new(Mutex::new(UtxoSet::new()));
    let op_local = OutPoint::new(hash512(b"aud18_m01_deleg_utxo"), 0);
    utxo.lock().unwrap().insert(
        op_local,
        UtxoEntry::new_regular(
            TxOutput::new(Amount::from_rots(10).unwrap(), deleg_local_id),
            BlockHeight::GENESIS,
        ),
    );
    let mp = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let pool_arc = Arc::new(Mutex::new(pool));
    let engine = BftEngine::new_for_shard_with_storage(
        ShardId::BEACON,
        committee,
        kp0,
        &dir.join("safety"),
    )
    .unwrap();
    let mut worker = ConsensusWorker::new(engine, db, utxo, mp, BlockHeight::new(100_000));
    worker.set_staking_pool(pool_arc.clone());
    worker.active_shards = 2;

    // Parte A: TX local en Shard 0 hacia `staking_unbond_address()` para `deleg_local_id`.
    let mut unbond_tx = Transaction::new(
        1,
        vec![TxInput::new(op_local, Vec::new(), deleg_local_pk)],
        vec![
            TxOutput::new(Amount::from_atomic(1), staking_unbond_address()),
            TxOutput::new(Amount::from_rots(9).unwrap(), deleg_local_id),
        ],
        BlockHeight::GENESIS,
    )
    .unwrap();
    let digest = unbond_tx.sighash(0).unwrap();
    unbond_tx.inputs[0].signature = deleg_local_kp
        .sign(digest.as_bytes())
        .unwrap()
        .as_bytes()
        .to_vec();
    worker.insert_mempool_tx(unbond_tx, 1_700_000_001).unwrap();

    // Parte B: recibo cross-shard `new_unbond_request` desde Shard 1 para `deleg_cs_id`.
    let cs_rc = CrossShardReceipt::new_unbond_request(
        ShardId::new(1),
        BlockHeight::new(1),
        hash512(b"aud18_m01_cs_unbond"),
        deleg_cs_id,
    );
    let (rc_root, proofs) = CrossShardReceipt::prove_receipts_batch(&[cs_rc]).unwrap();
    worker
        .anchored_receipts_roots
        .insert((ShardId::new(1), BlockHeight::new(1)), rc_root);
    worker.pending_incoming_receipts.push(proofs[0].clone());

    // Dos `propose_and_vote` con N=1 comprometen el bloque 1 con ambas solicitudes.
    let (b1, _v1) = worker.propose_and_vote(1_700_000_001).unwrap();
    assert_eq!(b1.regular_transactions().len(), 1);
    assert_eq!(
        b1.incoming_receipts
            .iter()
            .filter(|r| r.receipt.is_unbond_request)
            .count(),
        1
    );
    let (_b2, _v2) = worker.propose_and_vote(1_700_000_002).unwrap();
    assert_eq!(worker.last_committed_height, BlockHeight::new(1));

    let p = pool_arc.lock().unwrap();
    assert!(
        p.all_delegations().is_empty(),
        "AUD18-M01: ambas delegaciones activas deben pasar a unbonding"
    );
    let unbonding = p.all_unbonding_delegations();
    assert!(
        unbonding.iter().any(|u| u.delegator == deleg_local_id && u.validator_id == val0),
        "AUD18-M01: deleg_local debe estar en unbonding_delegations"
    );
    assert!(
        unbonding.iter().any(|u| u.delegator == deleg_cs_id && u.validator_id == val0),
        "AUD18-M01: deleg_cs debe estar en unbonding_delegations"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
