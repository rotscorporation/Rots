//! Despachador de eventos de red P2P hacia el motor de consenso BFT.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use rots_consensus_types::{Block, BlockHeader};
use rots_crypto_hash::Hash512;
use rots_network::{NetworkEvent, NetworkHandle, NetworkMessage};
use rots_storage::{ChainMetadata, StorageCodec};
use rots_tx::Transaction;
use rots_types::BlockHeight;

use super::consensus_worker::{compute_global_state_root, SharedConsensusWorker};

#[inline]
fn lock_sync<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Valida estrictamente que un endpoint sea una dirección Tor Onion v3 (`<56 base32>.onion:<puerto>`).
pub fn is_valid_onion_v3_endpoint(endpoint: &str) -> bool {
    let Some((host, port_str)) = endpoint.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    let host_lower = host.to_ascii_lowercase();
    let Some(onion_label) = host_lower.strip_suffix(".onion") else {
        return false;
    };
    onion_label.len() == 56
        && onion_label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

const MAX_PENDING_COMPACT_BLOCKS: usize = 64;
const MAX_KNOWN_ENDPOINTS: usize = 512;
/// Presupuesto máximo de bytes por lote `BlocksResponse` (12 MiB < 16 MiB del marco TCP),
/// permitiendo transferir bloques confidenciales STARK de ~424 KB - 2 MB sin superar el límite de frame.
const MAX_BLOCKS_RESPONSE_BUDGET_BYTES: usize = 12 * 1024 * 1024;

struct PendingCompactBlock {
    header: BlockHeader,
    coinbase: Transaction,
    expected_short_ids: Vec<[u8; 16]>,
    slots: Vec<Option<Transaction>>,
}

/// Estado auxiliar para reconstrucción de Compact Blocks y persistencia PEX (`peers.db`).
#[derive(Default)]
pub struct NetworkEventState {
    pending_compact_blocks: HashMap<Hash512, PendingCompactBlock>,
    known_endpoints: HashSet<String>,
    peers_db_path: Option<PathBuf>,
    tor_only: bool,
    last_catchup_request: Option<std::time::Instant>,
    peer_heights: HashMap<std::net::SocketAddr, BlockHeight>,
}

impl NetworkEventState {
    pub fn new(peers_db_path: Option<PathBuf>, tor_only: bool, initial_peers: &[String]) -> Self {
        let mut known_endpoints = HashSet::new();
        for p in initial_peers {
            known_endpoints.insert(p.clone());
        }
        Self {
            pending_compact_blocks: HashMap::new(),
            known_endpoints,
            peers_db_path,
            tor_only,
            last_catchup_request: None,
            peer_heights: HashMap::new(),
        }
    }

    fn is_safe_pex_endpoint(endpoint: &str, tor_only: bool) -> bool {
        if endpoint.is_empty()
            || endpoint.len() > 255
            || endpoint.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return false;
        }
        if is_valid_onion_v3_endpoint(endpoint) {
            return true;
        }
        if tor_only {
            return false;
        }
        // Anti-SSRF: rechazar cualquier dominio con ".onion" malformado o IPs loopback/privadas/link-local
        let lower = endpoint.to_ascii_lowercase();
        if lower.contains(".onion") {
            return false;
        }
        if let Ok(sock) = endpoint.parse::<std::net::SocketAddr>() {
            return match sock.ip() {
                IpAddr::V4(v4) => {
                    !(v4.is_loopback()
                        || v4.is_private()
                        || v4.is_link_local()
                        || v4.is_unspecified()
                        || v4.is_multicast())
                }
                IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()),
            };
        }
        // Rechazar hostnames que apunten a localhost o dominios internos
        let host = endpoint.rsplit_once(':').map(|(h, _)| h).unwrap_or(endpoint);
        let host_lower = host.to_ascii_lowercase();
        host_lower != "localhost" && !host_lower.ends_with(".local") && !host_lower.ends_with(".internal")
    }

    fn persist_new_endpoint(&mut self, endpoint: &str) -> bool {
        if self.known_endpoints.len() >= MAX_KNOWN_ENDPOINTS {
            return false;
        }
        if !self.known_endpoints.insert(endpoint.to_string()) {
            return false;
        }
        if let Some(ref path) = self.peers_db_path {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                use std::io::Write;
                let _ = writeln!(file, "{}", endpoint);
            }
        }
        true
    }
}

/// Manejador de eventos de red para el nodo validador.
pub struct NetworkEventHandler;

impl NetworkEventHandler {
    /// Procesa un evento de red individual sin estado de Compact Blocks ni `peers.db`.
    pub async fn handle_event(
        event: NetworkEvent,
        worker: &SharedConsensusWorker,
        network: &NetworkHandle,
    ) {
        let mut state = NetworkEventState::default();
        Self::handle_event_with_state(event, worker, network, &mut state).await;
    }

    /// Procesa un evento de red individual con soporte de Compact Blocks, State Sync autenticado y PEX persistente.
    pub async fn handle_event_with_state(
        event: NetworkEvent,
        worker: &SharedConsensusWorker,
        network: &NetworkHandle,
        state: &mut NetworkEventState,
    ) {
        match event {
            NetworkEvent::PeerConnected { addr, best_height } => {
                println!("  [P2P] Peer conectado: {} | Altura reportada: #{}", addr, best_height);
                state.peer_heights.insert(addr, best_height);
                let _ = network.send_direct(addr, NetworkMessage::GetPeers).await;

                let local_height = {
                    let w = lock_sync(worker);
                    w.last_committed_height
                };
                if best_height > local_height {
                    if let Some(start_raw) = local_height.as_u64().checked_add(1) {
                        let count = ((best_height.as_u64() - local_height.as_u64()).min(50)) as u32;
                        let start_height = BlockHeight::from(start_raw);
                        println!(
                            "  [Sync] Peer {} tiene altura #{}, local #{}. Solicitando lote de {} bloques desde #{}...",
                            addr, best_height, local_height, count, start_height
                        );
                        let _ = network
                            .send_direct(addr, NetworkMessage::GetBlocks { start_height, count })
                            .await;
                    }
                }
            }
            NetworkEvent::PeerDisconnected { addr } => {
                state.peer_heights.remove(&addr);
                println!("  [P2P] Peer desconectado: {}", addr);
            }
            NetworkEvent::PeersDiscovered { peers, from } => {
                let mut added = 0usize;
                for ep in peers {
                    let trimmed = ep.trim();
                    if !NetworkEventState::is_safe_pex_endpoint(trimmed, state.tor_only) {
                        continue;
                    }
                    if state.persist_new_endpoint(trimmed) {
                        added += 1;
                        let _ = network.register_known_endpoint(trimmed.to_string()).await;
                        let _ = network.connect_endpoint(trimmed.to_string()).await;
                    }
                }
                if added > 0 {
                    println!(
                        "  [PEX] {} nuevo(s) peer(s) descubierto(s) vía {} y persistidos en peers.db",
                        added, from
                    );
                }
            }
            NetworkEvent::BlockReceived { block, from } => {
                println!(
                    "  [BFT] Propuesta recibida: Bloque #{} (Vista {}) desde {} [Hash: {}]",
                    block.header.height,
                    block.header.view,
                    from,
                    block.block_hash()
                );
                Self::process_assembled_block(&block, from, worker, network, state).await;
            }
            NetworkEvent::CompactBlockReceived {
                header,
                coinbase,
                short_tx_ids,
                from,
            } => {
                let block_hash = header.block_hash();
                if short_tx_ids.is_empty() {
                    if let Ok(block) = Block::new(*header, vec![*coinbase]) {
                        Self::process_assembled_block(&block, from, worker, network, state).await;
                    }
                    return;
                }

                let mut slots: Vec<Option<Transaction>> = vec![None; short_tx_ids.len()];
                let mut missing_indices: Vec<u32> = Vec::new();
                {
                    let w = lock_sync(worker);
                    let mempool = lock_sync(&w.mempool);
                    let mut by_short: HashMap<[u8; 16], Transaction> = HashMap::new();
                    for entry in mempool.entries() {
                        let id = entry.transaction.tx_id();
                        let mut short = [0u8; 16];
                        short.copy_from_slice(&id.as_bytes()[..16]);
                        by_short.insert(short, entry.transaction.clone());
                    }
                    for (idx, short) in short_tx_ids.iter().enumerate() {
                        if let Some(tx) = by_short.get(short) {
                            slots[idx] = Some(tx.clone());
                        } else if let Ok(idx_u32) = u32::try_from(idx) {
                            missing_indices.push(idx_u32);
                        }
                    }
                }

                if missing_indices.is_empty() {
                    let mut txs = Vec::with_capacity(1 + slots.len());
                    txs.push(*coinbase);
                    for s in slots.into_iter().flatten() {
                        txs.push(s);
                    }
                    if let Ok(block) = Block::new(*header, txs) {
                        Self::process_assembled_block(&block, from, worker, network, state).await;
                    }
                } else {
                    if state.pending_compact_blocks.len() >= MAX_PENDING_COMPACT_BLOCKS {
                        if let Some(oldest_key) = state.pending_compact_blocks.keys().next().copied() {
                            state.pending_compact_blocks.remove(&oldest_key);
                        }
                    }
                    state.pending_compact_blocks.insert(
                        block_hash,
                        PendingCompactBlock {
                            header: *header,
                            coinbase: *coinbase,
                            expected_short_ids: short_tx_ids,
                            slots,
                        },
                    );
                    let _ = network
                        .send_direct(
                            from,
                            NetworkMessage::GetBlockTxs {
                                block_hash,
                                missing_indices,
                            },
                        )
                        .await;
                }
            }
            NetworkEvent::GetBlockTxsRequested {
                block_hash,
                missing_indices,
                from,
            } => {
                let block_opt = {
                    let (cached, db_arc) = {
                        let w = lock_sync(worker);
                        (w.engine.state.get_block(&block_hash).cloned(), w.db.clone())
                    };
                    if cached.is_some() {
                        cached
                    } else {
                        let db = lock_sync(&db_arc);
                        db.get_block_by_hash(&block_hash).ok()
                    }
                };
                if let Some(block) = block_opt {
                    let reg_txs = block.regular_transactions();
                    let mut txs: Vec<(u32, Transaction)> = Vec::new();
                    for idx in missing_indices {
                        if let Some(tx) = reg_txs.get(idx as usize) {
                            txs.push((idx, tx.clone()));
                        }
                    }
                    if !txs.is_empty() {
                        let _ = network
                            .send_direct(
                                from,
                                NetworkMessage::BlockTxsResponse {
                                    block_hash,
                                    transactions: txs,
                                },
                            )
                            .await;
                    }
                }
            }
            NetworkEvent::BlockTxsReceived {
                block_hash,
                transactions,
                from,
            } => {
                if transactions.is_empty() {
                    return;
                }
                let is_complete = {
                    let Some(pending) = state.pending_compact_blocks.get_mut(&block_hash) else {
                        return;
                    };
                    // Solo aceptar transacciones cuyo short_tx_id de 16 bytes coincida exactamente con el slot esperado
                    // (evita que un tercero envíe respuestas falsas/vacías para destruir el compact block pendiente)
                    for (idx, tx) in transactions {
                        let idx_usize = idx as usize;
                        if let (Some(slot), Some(expected_short)) = (
                            pending.slots.get_mut(idx_usize),
                            pending.expected_short_ids.get(idx_usize),
                        ) {
                            if slot.is_none() && tx.tx_id().as_bytes()[..16] == expected_short[..] {
                                *slot = Some(tx);
                            }
                        }
                    }
                    pending.slots.iter().all(|s| s.is_some())
                };

                if is_complete {
                    if let Some(pending) = state.pending_compact_blocks.remove(&block_hash) {
                        let mut txs = Vec::with_capacity(1 + pending.slots.len());
                        txs.push(pending.coinbase);
                        for s in pending.slots.into_iter().flatten() {
                            txs.push(s);
                        }
                        if let Ok(block) = Block::new(pending.header, txs) {
                            Self::process_assembled_block(&block, from, worker, network, state).await;
                        }
                    }
                }
            }
            NetworkEvent::VoteReceived { vote, from } => {
                let (qc_opt, new_height) = {
                    let mut w = lock_sync(worker);
                    let res = w.handle_vote(vote.clone());
                    (res, w.last_committed_height)
                };
                let _ = network.update_local_height(new_height).await;

                match qc_opt {
                    Ok(Some(qc)) => {
                        let _ = network.broadcast_vote(vote).await;
                        println!(
                            "  [BFT] ¡Quórum supermayoritario alcanzado para Bloque {}! Difundiendo QC a la red...",
                            qc.block_hash
                        );
                        let _ = network.broadcast_qc(qc).await;
                    }
                    Ok(None) => {
                        // Reenviar voto solo tras validación criptográfica y de comité
                        let _ = network.broadcast_vote(vote).await;
                    }
                    Err(e) => {
                        println!("  [BFT] Voto inválido desde {}: {}", from, e);
                    }
                }
            }
            NetworkEvent::QcReceived { qc, from } => {
                let (res, new_height, missing_qc_block) = {
                    let mut w = lock_sync(worker);
                    let r = w.handle_qc(&qc);
                    let missing = !qc.is_genesis()
                        && w.engine.state.get_block(&qc.block_hash).is_none()
                        && lock_sync(&w.db).get_block_by_hash(&qc.block_hash).is_err();
                    (r, w.last_committed_height, missing)
                };
                let _ = network.update_local_height(new_height).await;
                match res {
                    Ok(()) => {
                        let qc_height = qc.height;
                        let _ = network.broadcast_qc(qc).await;
                        if missing_qc_block
                            || qc_height.as_u64() > new_height.as_u64().saturating_add(1)
                        {
                            Self::maybe_request_catchup(from, qc_height, worker, network, state).await;
                        }
                    }
                    Err(e) => {
                        println!("  [BFT] QC inválido desde {}: {}", from, e);
                    }
                }
            }
            NetworkEvent::TxReceived { tx, from } => {
                let tx_id = tx.tx_id();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let res = {
                    let mut w = lock_sync(worker);
                    w.insert_mempool_tx(tx.clone(), now)
                };
                match res {
                    Ok(_) => {
                        let _ = network.broadcast_tx(tx).await;
                    }
                    Err(e) => {
                        println!("  [Mempool] Tx {} rechazada desde {}: {}", tx_id, from, e);
                    }
                }
            }
            NetworkEvent::CrListReceived { cr_list: _, from } => {
                // Las crLists sin firma de validador son ignoradas en producción (use SignedCrListReceived)
                let _ = from;
            }
            NetworkEvent::SignedCrListReceived {
                signed_cr_list,
                from,
            } => {
                let res = {
                    let mut w = lock_sync(worker);
                    w.handle_signed_crlist(&signed_cr_list)
                };
                match res {
                    Ok(_) => {
                        let _ = network.broadcast_signed_cr_list(signed_cr_list).await;
                    }
                    Err(e) => {
                        println!("  [crList] SignedInclusionList rechazada desde {}: {}", from, e);
                    }
                }
            }
            NetworkEvent::EncryptedTxReceived { entry, from } => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let res = {
                    let mut w = lock_sync(worker);
                    w.insert_encrypted_mempool_tx_with_share((*entry).clone(), now)
                };
                match res {
                    Ok((blind_id, share_opt)) => {
                        let _ = network.broadcast_encrypted_tx(*entry).await;
                        if let Some(share) = share_opt {
                            let _ = network.broadcast_decryption_share(blind_id, share).await;
                        }
                    }
                    Err(e) => {
                        println!("  [Mempool Cifrada] Tx rechazada desde {}: {}", from, e);
                    }
                }
            }
            NetworkEvent::DecryptionShareReceived {
                blind_id,
                share,
                from,
            } => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let res = {
                    let mut w = lock_sync(worker);
                    w.handle_decryption_share(&blind_id, share.clone(), now)
                };
                match res {
                    Ok(_) => {
                        let _ = network.broadcast_decryption_share(blind_id, share).await;
                    }
                    Err(e) => {
                        println!("  [Umbral] Cuota de descifrado inválida desde {}: {}", from, e);
                    }
                }
            }
            NetworkEvent::GetBlocksRequested {
                start_height,
                count,
                from,
            } => {
                println!(
                    "  [Sync] Solicitud de sincronización de {}: {} bloques desde #{}",
                    from, count, start_height
                );
                // Desacoplar el lock del worker del acceso a disco y adquirir db por bloque individual
                let db_arc = { lock_sync(worker).db.clone() };
                let is_pruned = { lock_sync(&db_arc).is_block_pruned(start_height) };
                let mut blocks = Vec::new();
                if !is_pruned {
                    let limit = (count as u64).min(50);
                    let mut batch_bytes = 4usize;
                    for offset in 0..limit {
                        let Some(target_raw) = start_height.as_u64().checked_add(offset) else {
                            break;
                        };
                        let target_h = BlockHeight::from(target_raw);
                        let b_opt = { lock_sync(&db_arc).get_block_by_height(target_h).ok() };
                        if let Some(b) = b_opt {
                            let encoded_len = StorageCodec::encode_block(&b).len() + 4;
                            if !blocks.is_empty()
                                && batch_bytes.saturating_add(encoded_len)
                                    > MAX_BLOCKS_RESPONSE_BUDGET_BYTES
                            {
                                break;
                            }
                            batch_bytes = batch_bytes.saturating_add(encoded_len);
                            blocks.push(b);
                        } else {
                            break;
                        }
                    }
                    // Incluir también el bloque punta con QC aún pendiente de commit 2-chain si es consecutivo,
                    // para que el peer rezagado pueda certificar el último bloque comprometido y continuar votando.
                    let expected_next_h = blocks
                        .last()
                        .and_then(|b| b.header.height.next())
                        .unwrap_or(start_height);
                    let pending_tip_opt = {
                        let w = lock_sync(worker);
                        let hqc = &w.engine.state.highest_qc;
                        if !hqc.is_genesis() && hqc.height == expected_next_h {
                            w.engine.state.get_block(&hqc.block_hash).cloned()
                        } else {
                            None
                        }
                    };
                    if let Some(tip_block) = pending_tip_opt {
                        let encoded_len = StorageCodec::encode_block(&tip_block).len() + 4;
                        if blocks.is_empty()
                            || batch_bytes.saturating_add(encoded_len)
                                <= MAX_BLOCKS_RESPONSE_BUDGET_BYTES
                        {
                            blocks.push(tip_block);
                        }
                    }
                }
                if is_pruned {
                    Self::send_authenticated_snapshot(worker, network, from).await;
                } else if !blocks.is_empty() {
                    println!(
                        "  [Sync] Transfiriendo {} bloques históricos a {}",
                        blocks.len(),
                        from
                    );
                    let _ = network
                        .send_direct(from, NetworkMessage::BlocksResponse { blocks })
                        .await;
                }
            }
            NetworkEvent::BlocksReceived { blocks, from } => {
                let total = blocks.len();
                let batch_res = {
                    let mut w = lock_sync(worker);
                    w.apply_historical_batch(&blocks)
                };
                match batch_res {
                    Ok((applied, last_height)) => {
                        if applied > 0 {
                            let _ = network.update_local_height(last_height).await;
                            println!(
                                "  [Sync] Sincronizados y persistidos {}/{} bloques certificados desde {} (Nueva altura local: #{})",
                                applied, total, from, last_height
                            );
                            if applied + 1 >= total {
                                if let Some(next_raw) = last_height.as_u64().checked_add(1) {
                                    let next_start = BlockHeight::from(next_raw);
                                    let _ = network
                                        .send_direct(
                                            from,
                                            NetworkMessage::GetBlocks {
                                                start_height: next_start,
                                                count: 50,
                                            },
                                        )
                                        .await;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("  [Sync] Lote de bloques rechazado desde {}: {}", from, e);
                    }
                }
            }
            NetworkEvent::ChallengeReceived {
                nonce,
                session_transcript,
                from,
            } => {
                let response_opt = {
                    let w = lock_sync(worker);
                    w.respond_to_challenge(&nonce, &session_transcript)
                };
                if let Some((signature, public_key, validator_id)) = response_opt {
                    let _ = network
                        .send_direct(
                            from,
                            NetworkMessage::HandshakeChallengeResponse {
                                signature,
                                public_key,
                                validator_id,
                            },
                        )
                        .await;
                }
            }
            NetworkEvent::TimeoutVoteReceived {
                timeout_vote,
                from: _,
            } => {
                let res = {
                    let mut w = lock_sync(worker);
                    w.engine.handle_timeout_vote(timeout_vote.clone())
                };
                match res {
                    Ok(Some(tc)) => {
                        let _ = network.broadcast_timeout_vote(timeout_vote).await;
                        let _ = network.broadcast_timeout_cert(tc).await;
                    }
                    Ok(None) => {
                        let _ = network.broadcast_timeout_vote(timeout_vote).await;
                    }
                    Err(_) => {}
                }
            }
            NetworkEvent::TimeoutCertReceived { timeout_cert, from } => {
                let res = {
                    let mut w = lock_sync(worker);
                    w.engine.handle_timeout_certificate(&timeout_cert)
                };
                match res {
                    Ok(()) => {
                        let _ = network.broadcast_timeout_cert(timeout_cert).await;
                    }
                    Err(e) => {
                        println!("  [BFT] TimeoutCertificate inválido desde {}: {}", from, e);
                    }
                }
            }
            NetworkEvent::StateSnapshotRequested { from } => {
                Self::send_authenticated_snapshot(worker, network, from).await;
            }
            NetworkEvent::StateSnapshotReceived {
                height,
                state_root,
                snapshot_bytes,
                header,
                quorum_cert,
                from,
            } => {
                // C-02 / C-STOR-01: State Sync estrictamente autenticado y verificado EN MEMORIA ANTES de tocar disco.
                let (Some(hdr), Some(qc)) = (header, quorum_cert) else {
                    eprintln!(
                        "  [State Sync] Snapshot no autenticado (sin header+QC) rechazado desde {}",
                        from
                    );
                    return;
                };

                let applied = {
                    let mut w = lock_sync(worker);
                    if height <= w.last_committed_height {
                        false
                    } else if hdr.height != height
                        || hdr.state_root != state_root
                        || qc.block_hash != hdr.block_hash()
                        || qc.height != height
                        || qc.view != hdr.view
                        || qc.is_genesis()
                        || hdr.view.as_u64() >= u64::MAX - 1
                    {
                        eprintln!(
                            "  [State Sync] Discrepancia de metadatos header/QC en snapshot desde {}",
                            from
                        );
                        false
                    } else if w.engine.verify_qc_with_grace(&qc).is_err() {
                        eprintln!(
                            "  [State Sync] QuorumCertificate inválido en snapshot desde {} (rechazado)",
                            from
                        );
                        false
                    } else {
                        // Decodificar en memoria SIN escribir nada en disco ni tocar el WAL (cierra C-STOR-01)
                        let decoded_res = {
                            let db = lock_sync(&w.db);
                            db.decode_utxo_snapshot_bytes(&snapshot_bytes)
                        };
                        match decoded_res {
                            Ok((imported_utxo, _)) => {
                                let staking_root = w
                                    .staking_pool
                                    .as_ref()
                                    .map(|p| lock_sync(p).state_root());
                                let account_root = w.account_state.as_ref().map(|a| {
                                    let mut acc = lock_sync(a).clone();
                                    acc.consolidate_from_utxo_set(&imported_utxo, height);
                                    acc.compute_state_root()
                                });
                                let expected_global = compute_global_state_root(
                                    imported_utxo.state_root(),
                                    staking_root,
                                    account_root,
                                );
                                // Permitir coincidencia con raíz global o raíz UTXO pura cuando el emisor no tiene staking activo
                                if expected_global == state_root || imported_utxo.state_root() == state_root {
                                    let persist_ok = {
                                        let db = lock_sync(&w.db);
                                        let r1 = db.commit_verified_utxo_snapshot(&imported_utxo, height.as_u64());
                                        let r2 = db.put_qc(&qc);
                                        let genesis_hash = db
                                            .load_metadata()
                                            .ok()
                                            .flatten()
                                            .map(|m| m.genesis_hash)
                                            .unwrap_or(Hash512::ZERO);
                                        let meta = ChainMetadata {
                                            genesis_hash,
                                            highest_height: height,
                                            highest_view: hdr.view.max(qc.view),
                                            highest_qc: qc.clone(),
                                        };
                                        let r3 = db.save_metadata(&meta);
                                        r1.is_ok() && r2.is_ok() && r3.is_ok()
                                    };
                                    if persist_ok {
                                        *lock_sync(&w.utxo_set) = imported_utxo.clone();
                                        if let Some(ref acc_arc) = w.account_state {
                                            let mut acc = lock_sync(acc_arc);
                                            acc.consolidate_from_utxo_set(&imported_utxo, height);
                                            let _ = lock_sync(&w.db).save_account_snapshot(acc.accounts());
                                        }
                                        w.last_committed_height = height;
                                        if qc.view > w.engine.state.highest_qc.view {
                                            w.engine.state.highest_qc = qc.clone();
                                        }
                                        // Usar hdr.justify_qc (2-chain parent QC) para locked_qc, nunca 1-chain qc
                                        let _ = w.engine.safety.update_locked_qc(&hdr.justify_qc);
                                        if qc.view >= w.engine.pacemaker.current_view() {
                                            w.engine.pacemaker.advance_to(qc.view.next());
                                        }
                                        println!(
                                            "  [State Sync] Snapshot UTXO autenticado con QC verificado en memoria y aplicado desde {} en altura #{}.",
                                            from, height
                                        );
                                        true
                                    } else {
                                        eprintln!(
                                            "  [State Sync] Error al persistir snapshot verificado desde {}",
                                            from
                                        );
                                        false
                                    }
                                } else {
                                    eprintln!(
                                        "  [State Sync] Snapshot rechazado EN MEMORIA desde {}: state_root no coincide (disco/WAL intactos).",
                                        from
                                    );
                                    false
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "  [State Sync] Snapshot corrupto rechazado en memoria desde {}: {}",
                                    from, e
                                );
                                false
                            }
                        }
                    }
                };
                if applied {
                    let _ = network.update_local_height(height).await;
                }
            }
        }
    }

    async fn send_authenticated_snapshot(
        worker: &SharedConsensusWorker,
        network: &NetworkHandle,
        to: std::net::SocketAddr,
    ) {
        let snap_opt = {
            let w = lock_sync(worker);
            let height = w.last_committed_height;
            let utxo = lock_sync(&w.utxo_set);
            let staking_root = w.staking_pool.as_ref().map(|p| lock_sync(p).state_root());
            let account_root = w
                .account_state
                .as_ref()
                .map(|a| lock_sync(a).compute_state_root());
            let state_root = compute_global_state_root(utxo.state_root(), staking_root, account_root);
            let db = lock_sync(&w.db);
            let header = db.get_block_header_by_height(height).ok().map(Box::new);
            let qc = header
                .as_ref()
                .and_then(|h| db.get_qc_by_view(h.view).ok())
                .or_else(|| {
                    if w.engine.state.highest_qc.height == height {
                        Some(w.engine.state.highest_qc.clone())
                    } else {
                        None
                    }
                });
            db.export_utxo_snapshot_bytes_at_height(&utxo, height.as_u64())
                .ok()
                .map(|bytes| (height, state_root, bytes, header, qc))
        };
        if let Some((height, state_root, snapshot_bytes, header, quorum_cert)) = snap_opt {
            let _ = network
                .send_direct(
                    to,
                    NetworkMessage::StateSnapshotResponse {
                        height,
                        state_root,
                        snapshot_bytes,
                        header,
                        quorum_cert,
                    },
                )
                .await;
        }
    }

    /// Reintenta periódicamente la sincronización `GetBlocks` contra el peer conectado más adelantado
    /// (recupera solicitudes perdidas durante la latencia asimétrica de autenticación en Tor).
    pub async fn poll_pending_sync(
        worker: &SharedConsensusWorker,
        network: &NetworkHandle,
        state: &mut NetworkEventState,
    ) {
        let local_height = { lock_sync(worker).last_committed_height };
        let best_peer = state
            .peer_heights
            .iter()
            .filter(|(_, h)| **h > local_height)
            .max_by_key(|(_, h)| **h)
            .map(|(addr, h)| (*addr, *h));

        if let Some((addr, remote_height)) = best_peer {
            Self::maybe_request_catchup(addr, remote_height, worker, network, state).await;
        }
    }

    /// Solicita automáticamente `GetBlocks` al peer `from` cuando detecta bloques faltantes,
    /// aplicando un enfriamiento de 2 segundos para evitar tormentas de solicitudes.
    async fn maybe_request_catchup(
        from: std::net::SocketAddr,
        remote_height: BlockHeight,
        worker: &SharedConsensusWorker,
        network: &NetworkHandle,
        state: &mut NetworkEventState,
    ) {
        let now = std::time::Instant::now();
        if let Some(last) = state.last_catchup_request {
            if now.duration_since(last) < std::time::Duration::from_secs(2) {
                return;
            }
        }
        let local_height = { lock_sync(worker).last_committed_height };
        if remote_height <= local_height {
            return;
        }
        let Some(start_raw) = local_height.as_u64().checked_add(1) else {
            return;
        };
        let count = ((remote_height.as_u64() - local_height.as_u64()).clamp(1, 50)) as u32;
        let start_height = BlockHeight::from(start_raw);
        state.last_catchup_request = Some(now);
        println!(
            "  [Sync Catch-Up] Rezagado (local #{}, red #{}). Solicitando {} bloque(s) desde #{} a {}...",
            local_height, remote_height, count, start_height, from
        );
        let _ = network
            .send_direct(from, NetworkMessage::GetBlocks { start_height, count })
            .await;
    }

    async fn process_assembled_block(
        block: &Block,
        from: std::net::SocketAddr,
        worker: &SharedConsensusWorker,
        network: &NetworkHandle,
        state: &mut NetworkEventState,
    ) {
        let height = block.header.height;
        let (is_validator, missing_parent, local_height) = {
            let w = lock_sync(worker);
            let p_hash = block.header.parent_hash;
            let missing = !p_hash.is_zero()
                && w.engine.state.get_block(&p_hash).is_none()
                && lock_sync(&w.db).get_block_by_hash(&p_hash).is_err();
            (w.is_validator(), missing, w.last_committed_height)
        };

        if missing_parent && height > local_height {
            Self::maybe_request_catchup(from, height, worker, network, state).await;
            return;
        }

        if is_validator {
            let (vote_res, new_height) = {
                let mut w = lock_sync(worker);
                let res = w.handle_proposal(block);
                (res, w.last_committed_height)
            };
            let _ = network.update_local_height(new_height).await;

            match vote_res {
                Ok(vote) => {
                    println!(
                        "  [BFT] Propuesta válida -> Reenviando bloque y emitiendo voto para Bloque #{}",
                        height
                    );
                    let _ = network.broadcast_compact_block(block).await;
                    let _ = network.broadcast_vote(vote).await;
                }
                Err(e) => {
                    println!("  [BFT] Propuesta rechazada (seguridad): {}", e);
                    if height > new_height {
                        Self::maybe_request_catchup(from, height, worker, network, state).await;
                    }
                }
            }
        } else {
            let (obs_res, new_height) = {
                let mut w = lock_sync(worker);
                let res = w.handle_proposal_observer(block);
                (res, w.last_committed_height)
            };
            let _ = network.update_local_height(new_height).await;
            if let Err(e) = obs_res {
                println!("  [Sync Observador] Bloque #{} rechazado: {}", height, e);
                if height > new_height {
                    Self::maybe_request_catchup(from, height, worker, network, state).await;
                }
            } else {
                let _ = network.broadcast_compact_block(block).await;
                println!(
                    "  [Sync Observador] Bloque #{} verificado y registrado en el árbol de consenso",
                    height
                );
            }
        }
    }
}
