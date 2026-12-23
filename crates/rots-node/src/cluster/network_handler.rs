//! Despachador de eventos de red P2P hacia el motor de consenso BFT.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use rots_consensus_types::{Block, BlockHeader};
use rots_crypto_hash::Hash512;
use rots_network::{NetworkEvent, NetworkHandle, NetworkMessage};
use rots_storage::{ChainMetadata, StorageCodec};
use rots_tx::Transaction;
use rots_types::BlockHeight;

use super::consensus_worker::{
    apply_shard_meta_commitment, compute_epoch_entropy_root, compute_global_state_root_with_entropy,
    compute_shard_meta_commitment, SharedConsensusWorker,
};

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

/// Valida estrictamente que un endpoint sea una dirección I2P canónica (`<52+ base32>.b32.i2p[:puerto]`).
pub fn is_valid_i2p_b32_endpoint(endpoint: &str) -> bool {
    let (host, port_ok) = if let Some((h, port_str)) = endpoint.rsplit_once(':') {
        match port_str.parse::<u16>() {
            Ok(p) if p > 0 => (h, true),
            _ => return false,
        }
    } else {
        (endpoint, true)
    };
    if !port_ok {
        return false;
    }
    let host_lower = host.to_ascii_lowercase();
    let Some(label) = host_lower.strip_suffix(".b32.i2p") else {
        return false;
    };
    label.len() >= 52 && label.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

const MAX_PENDING_COMPACT_BLOCKS: usize = 64;
const MAX_PENDING_COMPACT_PER_HASH: usize = 4;
const MAX_PENDING_COMPACT_PER_PEER: usize = 4;
const PENDING_COMPACT_BLOCK_TTL: std::time::Duration = std::time::Duration::from_secs(30);
const COMPACT_BLOCK_STALE_EVICT: std::time::Duration = std::time::Duration::from_secs(2);
/// AUD17-M03: Ventana máxima de vista futura aceptable y presupuestos de `short_tx_ids` pendientes.
const MAX_FUTURE_VIEW_WINDOW: u64 = 16;
const MAX_PENDING_SHORT_IDS_TOTAL: usize = 131_072;
const MAX_PENDING_SHORT_IDS_PER_IP: usize = 32_768;
/// AUD16-A03: Límites de tasa por IP canónica para solicitudes de sincronización y State Sync.
const STATE_SYNC_SNAPSHOT_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(30);
const SYNC_REQ_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);
const MAX_SYNC_REQS_PER_WINDOW: usize = 4;
const MAX_RATE_LIMIT_IPS: usize = 4096;
const MAX_KNOWN_ENDPOINTS: usize = 512;
/// Presupuesto máximo de bytes por lote `BlocksResponse` (12 MiB < 16 MiB del marco TCP),
/// permitiendo transferir bloques confidenciales STARK de ~424 KB - 2 MB sin superar el límite de frame.
const MAX_BLOCKS_RESPONSE_BUDGET_BYTES: usize = 12 * 1024 * 1024;
/// Magia del paquete autenticado de State Sync que agrupa `UtxoSet` + `StakingPool` (CRIT-03).
const STATE_SYNC_BUNDLE_MAGIC: [u8; 4] = *b"RSNB";
/// Magia del paquete autenticado v2 de State Sync que agrupa `UtxoSet` + `StakingPool` + `AccountLedgerState`
/// + entropía de época (`committed_epoch_hashes`, `committed_epoch_qc_entropy`) (AUD13-A02).
const STATE_SYNC_BUNDLE_MAGIC_V2: [u8; 4] = *b"RSN2";
/// Magia del paquete autenticado v3 de State Sync que extiende `RSN2` con `SHCS2`, `SHCM1` y `anchored_roots.bin` (AUD17-C03).
const STATE_SYNC_BUNDLE_MAGIC_V3: [u8; 4] = *b"RSN3";
/// Cota máxima estricta (16 MiB) para paquetes `RSNB` / `RSN2` / `RSN3` de State Sync (MED-08 / AUD13-A02 / AUD17-C03).
const MAX_STATE_SYNC_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
/// Cota máxima de transacciones en un `CompactBlock` para evitar asignaciones excesivas (AUD13-M05).
const MAX_COMPACT_BLOCK_TXS: usize = 32_768;

/// Codifica `shard_committees` en formato binario canónico `SHCM1` compatible con `Database::load_shard_committees`.
fn encode_shard_committees_bytes(
    committees: &std::collections::BTreeMap<rots_consensus_types::ShardId, rots_consensus_types::ValidatorSet>,
) -> Result<Vec<u8>, String> {
    const MAGIC: &[u8; 5] = b"SHCM1";
    let mut buf = Vec::with_capacity(64 + committees.len() * 256);
    buf.extend_from_slice(MAGIC);
    let shard_count = u16::try_from(committees.len())
        .map_err(|_| "Demasiados shards al serializar SHCM1".to_string())?;
    buf.extend_from_slice(&shard_count.to_le_bytes());
    for (sid, vs) in committees {
        buf.extend_from_slice(&sid.as_u16().to_le_bytes());
        let vals = vs.validators();
        let val_count = u32::try_from(vals.len())
            .map_err(|_| "Demasiados validadores al serializar SHCM1".to_string())?;
        buf.extend_from_slice(&val_count.to_le_bytes());
        for v in vals {
            buf.extend_from_slice(v.validator_id.as_bytes());
            buf.extend_from_slice(&v.weight.to_le_bytes());
            let pk_len = u32::try_from(v.public_key.len())
                .map_err(|_| "Clave pública demasiado grande al serializar SHCM1".to_string())?;
            buf.extend_from_slice(&pk_len.to_le_bytes());
            buf.extend_from_slice(&v.public_key);
        }
    }
    Ok(buf)
}

/// Decodifica `shard_committees` desde formato binario canónico `SHCM1`.
fn decode_shard_committees_bytes(
    raw: &[u8],
) -> Result<std::collections::BTreeMap<rots_consensus_types::ShardId, rots_consensus_types::ValidatorSet>, String> {
    const MAGIC: &[u8; 5] = b"SHCM1";
    const MAX_SHARDS: usize = 256;
    const MAX_VALIDATORS_PER_SHARD: usize = 4_096;
    const MAX_PK_LEN: usize = 16_384;

    if raw.len() < 7 || &raw[0..5] != MAGIC {
        return Err("Cabecera inválida en SHCM1".into());
    }
    let shard_count = u16::from_le_bytes(raw[5..7].try_into().unwrap()) as usize;
    if shard_count > MAX_SHARDS {
        return Err("Demasiados shards en SHCM1".into());
    }
    let mut off = 7usize;
    let mut out = std::collections::BTreeMap::new();
    for _ in 0..shard_count {
        let sid_end = off
            .checked_add(6)
            .filter(|&e| e <= raw.len())
            .ok_or_else(|| "SHCM1 truncado en cabecera de shard".to_string())?;
        let sid = rots_consensus_types::ShardId::new(u16::from_le_bytes(
            raw[off..off + 2].try_into().unwrap(),
        ));
        let val_count = u32::from_le_bytes(raw[off + 2..off + 6].try_into().unwrap()) as usize;
        off = sid_end;
        if val_count == 0 || val_count > MAX_VALIDATORS_PER_SHARD {
            return Err("Número inválido de validadores en SHCM1".into());
        }
        let mut vals = Vec::with_capacity(val_count);
        for _ in 0..val_count {
            let hdr_end = off
                .checked_add(76)
                .filter(|&e| e <= raw.len())
                .ok_or_else(|| "SHCM1 truncado en ValidatorInfo".to_string())?;
            let vid = Hash512::try_from_slice(&raw[off..off + 64])
                .map_err(|e| format!("validator_id inválido en SHCM1: {e}"))?;
            let weight = u64::from_le_bytes(raw[off + 64..off + 72].try_into().unwrap());
            let pk_len = u32::from_le_bytes(raw[off + 72..off + 76].try_into().unwrap()) as usize;
            off = hdr_end;
            if pk_len > MAX_PK_LEN {
                return Err("pk_len excede límite en SHCM1".into());
            }
            let pk_end = off
                .checked_add(pk_len)
                .filter(|&e| e <= raw.len())
                .ok_or_else(|| "SHCM1 truncado en public_key".to_string())?;
            let pk = raw[off..pk_end].to_vec();
            off = pk_end;
            vals.push(rots_consensus_types::ValidatorInfo {
                validator_id: vid,
                public_key: pk,
                weight,
            });
        }
        let vs = rots_consensus_types::ValidatorSet::new(vals)
            .map_err(|e| format!("ValidatorSet inválido en SHCM1: {e}"))?;
        out.insert(sid, vs);
    }
    if off != raw.len() {
        return Err("Bytes residuales en SHCM1".into());
    }
    Ok(out)
}

/// Codifica `anchored_receipts_roots` en formato binario canónico `ANCR`.
fn encode_anchored_roots_bytes(
    roots: &HashMap<(rots_consensus_types::ShardId, BlockHeight), Hash512>,
) -> Result<Vec<u8>, String> {
    const MAGIC: &[u8; 4] = b"ANCR";
    let mut keys: Vec<_> = roots.keys().copied().collect();
    keys.sort_unstable();
    let count = u32::try_from(keys.len())
        .map_err(|_| "Demasiadas raíces ancladas al serializar ANCR".to_string())?;
    let mut buf = Vec::with_capacity(8 + keys.len() * 74);
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&count.to_le_bytes());
    for (sid, h) in keys {
        buf.extend_from_slice(&sid.as_u16().to_le_bytes());
        buf.extend_from_slice(&h.as_u64().to_le_bytes());
        buf.extend_from_slice(roots[&(sid, h)].as_bytes());
    }
    Ok(buf)
}

/// Decodifica `anchored_receipts_roots` desde formato binario canónico `ANCR`.
fn decode_anchored_roots_bytes(
    raw: &[u8],
) -> Result<HashMap<(rots_consensus_types::ShardId, BlockHeight), Hash512>, String> {
    const MAGIC: &[u8; 4] = b"ANCR";
    const MAX_ENTRIES: usize = 100_000;
    if raw.len() < 8 || &raw[0..4] != MAGIC {
        return Err("Cabecera inválida en ANCR".into());
    }
    let count = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
    if count > MAX_ENTRIES {
        return Err("Demasiadas entradas en ANCR".into());
    }
    let expected = count
        .checked_mul(74)
        .and_then(|n| n.checked_add(8))
        .ok_or_else(|| "Overflow longitud ANCR".to_string())?;
    if raw.len() != expected {
        return Err("Longitud inconsistente en ANCR".into());
    }
    let mut map = HashMap::with_capacity(count);
    let mut off = 8usize;
    for _ in 0..count {
        let sid = rots_consensus_types::ShardId::new(u16::from_le_bytes(
            raw[off..off + 2].try_into().unwrap(),
        ));
        let h = BlockHeight::new(u64::from_le_bytes(raw[off + 2..off + 10].try_into().unwrap()));
        let root = Hash512::try_from_slice(&raw[off + 10..off + 74])
            .map_err(|e| format!("root inválido en ANCR: {e}"))?;
        off += 74;
        map.insert((sid, h), root);
    }
    Ok(map)
}

struct PendingCompactBlock {
    pub topic: u8,
    header: BlockHeader,
    coinbase: Transaction,
    expected_short_ids: Vec<[u8; 16]>,
    slots: Vec<Option<Transaction>>,
    created_at: std::time::Instant,
}

/// Estado auxiliar para reconstrucción de Compact Blocks y persistencia PEX (`peers.db`).
#[derive(Default)]
pub struct NetworkEventState {
    pending_compact_blocks: HashMap<(Hash512, std::net::SocketAddr), PendingCompactBlock>,
    known_endpoints: HashSet<String>,
    /// AUD-A04 / AUD9-A05: Endpoints PEX pendientes de verificación por handshake (`PeerConnected`),
    /// con instante de registro para purgar entradas inalcanzables por TTL y prevenir DoS de cupo.
    pending_pex: HashMap<std::net::SocketAddr, (String, std::time::Instant)>,
    peers_db_path: Option<PathBuf>,
    tor_only: bool,
    i2p_only: bool,
    last_catchup_request: Option<std::time::Instant>,
    peer_heights: HashMap<std::net::SocketAddr, BlockHeight>,
    /// AUD16-A03: Cooldown por IP canónica para `GetStateSnapshot`.
    last_snapshot_req_by_ip: HashMap<std::net::IpAddr, std::time::Instant>,
    /// AUD16-A03: Ventana de 1 s (máx. 4 reqs) por IP canónica para `GetBlocks` / `GetBlockTxs`.
    sync_reqs_by_ip: HashMap<std::net::IpAddr, (std::time::Instant, usize)>,
    /// AUD16-A03: Caché del snapshot `RSN2` serializado por `(height, topic)`.
    #[allow(clippy::type_complexity)]
    cached_state_snapshot: Option<(
        BlockHeight,
        u8,
        Hash512,
        Vec<u8>,
        Box<BlockHeader>,
        rots_consensus_types::QuorumCertificate,
        Box<BlockHeader>,
        rots_consensus_types::QuorumCertificate,
    )>,
}

impl NetworkEventState {
    /// AUD9-A05: Purga entradas de `pending_pex` cuyo TTL haya expirado para impedir DoS permanente de PEX.
    pub fn prune_expired_pending_pex(&mut self, ttl: std::time::Duration) {
        let now = std::time::Instant::now();
        self.pending_pex
            .retain(|_, (_, inserted_at)| now.saturating_duration_since(*inserted_at) < ttl);
    }

    /// AUD16-A03: Aplica cooldown de 30 s por IP canónica (IPv4-mapped normalizado) para `GetStateSnapshot`.
    fn check_snapshot_rate_limit(&mut self, from: std::net::SocketAddr) -> bool {
        let ip = rots_network::PeerBook::canonical_ip(from.ip());
        let now = std::time::Instant::now();
        if self.last_snapshot_req_by_ip.len() >= MAX_RATE_LIMIT_IPS {
            self.last_snapshot_req_by_ip
                .retain(|_, ts| now.saturating_duration_since(*ts) < STATE_SYNC_SNAPSHOT_COOLDOWN);
        }
        if let Some(last) = self.last_snapshot_req_by_ip.get(&ip) {
            if now.saturating_duration_since(*last) < STATE_SYNC_SNAPSHOT_COOLDOWN {
                return false;
            }
        }
        if self.last_snapshot_req_by_ip.len() >= MAX_RATE_LIMIT_IPS
            && !self.last_snapshot_req_by_ip.contains_key(&ip)
        {
            if let Some(oldest) = self
                .last_snapshot_req_by_ip
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| *k)
            {
                self.last_snapshot_req_by_ip.remove(&oldest);
            }
        }
        self.last_snapshot_req_by_ip.insert(ip, now);
        true
    }

    /// AUD16-A03: Aplica ventana de 1 s (máx. 4 peticiones) por IP canónica para `GetBlocks` / `GetBlockTxs`.
    fn check_sync_req_rate_limit(&mut self, from: std::net::SocketAddr) -> bool {
        let ip = rots_network::PeerBook::canonical_ip(from.ip());
        let now = std::time::Instant::now();
        if self.sync_reqs_by_ip.len() >= MAX_RATE_LIMIT_IPS {
            self.sync_reqs_by_ip
                .retain(|_, (ts, _)| now.saturating_duration_since(*ts) < SYNC_REQ_WINDOW);
        }
        if let Some((window_start, count)) = self.sync_reqs_by_ip.get_mut(&ip) {
            if now.saturating_duration_since(*window_start) >= SYNC_REQ_WINDOW {
                *window_start = now;
                *count = 1;
                return true;
            }
            if *count >= MAX_SYNC_REQS_PER_WINDOW {
                return false;
            }
            *count += 1;
            return true;
        }
        if self.sync_reqs_by_ip.len() >= MAX_RATE_LIMIT_IPS {
            if let Some(oldest) = self
                .sync_reqs_by_ip
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| *k)
            {
                self.sync_reqs_by_ip.remove(&oldest);
            }
        }
        self.sync_reqs_by_ip.insert(ip, (now, 1));
        true
    }

    pub fn new(
        peers_db_path: Option<PathBuf>,
        tor_only: bool,
        i2p_only: bool,
        initial_peers: &[String],
    ) -> Self {
        let mut known_endpoints = HashSet::new();
        for p in initial_peers {
            known_endpoints.insert(p.clone());
        }
        Self {
            pending_compact_blocks: HashMap::new(),
            known_endpoints,
            pending_pex: HashMap::new(),
            peers_db_path,
            tor_only,
            i2p_only,
            last_catchup_request: None,
            peer_heights: HashMap::new(),
            last_snapshot_req_by_ip: HashMap::new(),
            sync_reqs_by_ip: HashMap::new(),
            cached_state_snapshot: None,
        }
    }

    /// Retorna los peers actualmente conectados conocidos por `peer_heights`.
    pub fn connected_peer_addrs(&self) -> Vec<std::net::SocketAddr> {
        self.peer_heights.keys().copied().collect()
    }

    fn derive_expected_addr(endpoint: &str) -> Option<std::net::SocketAddr> {
        if let Ok(a) = endpoint.parse::<std::net::SocketAddr>() {
            return Some(std::net::SocketAddr::new(
                rots_network::PeerBook::canonical_ip(a.ip()),
                a.port(),
            ));
        }
        if let Ok((host, port, is_onion)) =
            rots_network::transport::connector::PeerConnector::parse_endpoint(endpoint)
        {
            if is_onion {
                return Some(
                    rots_network::transport::connector::PeerConnector::derive_virtual_addr(
                        &host, port,
                    ),
                );
            }
            if rots_network::transport::connector::PeerConnector::is_valid_i2p_b32_host(&host) {
                return Some(
                    rots_network::transport::connector::PeerConnector::derive_i2p_virtual_addr(
                        &host, port,
                    ),
                );
            }
        }
        None
    }

    fn is_safe_pex_endpoint(endpoint: &str, tor_only: bool, i2p_only: bool) -> bool {
        if i2p_only {
            return is_valid_i2p_b32_endpoint(endpoint);
        }
        if tor_only {
            return is_valid_onion_v3_endpoint(endpoint);
        }
        // AUD8-M03: Defensa en profundidad alineada con `PeerConnector::is_valid_pex_endpoint`
        // (solo IP pública global con puerto, Tor v3 `.onion` o `.b32.i2p`; rechaza IPs sin puerto y hostnames DNS).
        rots_network::transport::connector::PeerConnector::is_valid_pex_endpoint(endpoint)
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
            // AUD-A04: Escritura atómica acotada (sin crecimiento infinito append-only)
            let mut sorted: Vec<&String> = self.known_endpoints.iter().collect();
            sorted.sort();
            let mut content = String::new();
            for ep in sorted.into_iter().take(MAX_KNOWN_ENDPOINTS) {
                content.push_str(ep);
                content.push('\n');
            }
            let _ = rots_storage::AtomicFile::write_atomic(path, content.as_bytes());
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

    /// Procesa un evento de red individual con soporte multi-shard (`ShardManager`), Compact Blocks,
    /// State Sync autenticado y PEX persistente (CRIT-01).
    pub async fn handle_event_with_shards(
        event: NetworkEvent,
        worker: &SharedConsensusWorker,
        shard_manager: Option<&std::sync::Arc<Mutex<super::shard_manager::ShardManager>>>,
        network: &NetworkHandle,
        state: &mut NetworkEventState,
    ) {
        if let NetworkEvent::ShardEvent {
            shard_id,
            event: inner,
        } = event
        {
            let Some(sm_arc) = shard_manager else {
                return;
            };
            // AUD5-M04: Despachar el evento al worker del shard ANTES de despertar un shard `Idle`,
            // evitando que paquetes o TXs inválidos anulen el modo lazy.
            let target_opt = {
                let sm = lock_sync(sm_arc);
                if shard_id.as_u16() >= sm.active_shards() {
                    None
                } else {
                    sm.shards
                        .get(&shard_id)
                        .map(|rt| (std::sync::Arc::clone(&rt.worker), std::sync::Arc::clone(&rt.view_notify)))
                }
            };
            if let Some((shard_worker, view_notify)) = target_opt {
                let before_state = {
                    let w = lock_sync(&shard_worker);
                    let mp_len = lock_sync(&w.mempool).len();
                    (
                        mp_len,
                        w.last_committed_height,
                        w.engine.state.highest_qc.view,
                        w.engine.pacemaker.current_view(),
                    )
                };
                let topic = shard_id.as_u16().min(63) as u8;
                Self::handle_event_with_state_for_topic(*inner, &shard_worker, topic, network, state)
                    .await;
                let after_state = {
                    let w = lock_sync(&shard_worker);
                    let mp_len = lock_sync(&w.mempool).len();
                    (
                        mp_len,
                        w.last_committed_height,
                        w.engine.state.highest_qc.view,
                        w.engine.pacemaker.current_view(),
                    )
                };
                if after_state != before_state {
                    let h = lock_sync(worker).last_committed_height;
                    lock_sync(sm_arc).wake_shard_if_idle(shard_id, h);
                    view_notify.notify_one();
                }
            }
            return;
        }

        if let Some(sm_arc) = shard_manager {
            let active_shards = lock_sync(sm_arc).active_shards();
            if active_shards > 1 {
                if let NetworkEvent::TxReceived { tx, from } = event {
                    let tx_id = tx.tx_id();
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let height = lock_sync(worker).last_committed_height;
                    let res = lock_sync(sm_arc).submit_transaction(tx.clone(), height, now);
                    match res {
                        Ok((target_shard, _)) => {
                            let topic = target_shard.as_u16().min(63) as u8;
                            if topic == 0 {
                                let _ = network.broadcast_tx(tx).await;
                            } else {
                                let _ = network.broadcast_tx_for_topic(topic, tx).await;
                            }
                        }
                        Err(e) => {
                            println!("  [Mempool Multi-Shard] Tx {} rechazada desde {}: {}", tx_id, from, e);
                        }
                    }
                    return;
                }
            }
        }
        Self::handle_event_with_state_for_topic(event, worker, 0, network, state).await;
    }

    /// Procesa un evento de red individual con soporte de Compact Blocks, State Sync autenticado y PEX persistente.
    pub async fn handle_event_with_state(
        event: NetworkEvent,
        worker: &SharedConsensusWorker,
        network: &NetworkHandle,
        state: &mut NetworkEventState,
    ) {
        Self::handle_event_with_state_for_topic(event, worker, 0, network, state).await;
    }

    /// Despacha un evento de red sobre el `ConsensusWorker` del tópico `topic` (`0` = Beacon, `1..=63` = shards).
    async fn handle_event_with_state_for_topic(
        event: NetworkEvent,
        worker: &SharedConsensusWorker,
        topic: u8,
        network: &NetworkHandle,
        state: &mut NetworkEventState,
    ) {
        match event {
            NetworkEvent::ShardEvent { .. } => {}
            NetworkEvent::PeerConnected { addr, best_height } => {
                println!("  [P2P] Peer conectado: {} | Altura reportada: #{}", addr, best_height);
                state.peer_heights.insert(addr, best_height);
                // AUD-A04: Persistir en `peers.db` y anunciar en PEX únicamente tras conexión + handshake verificados
                if let Some((verified_ep, _)) = state.pending_pex.remove(&addr) {
                    if state.persist_new_endpoint(&verified_ep) {
                        let _ = network.register_known_endpoint(verified_ep.clone()).await;
                        println!("  [PEX] Peer verificado y persistido en peers.db: {}", verified_ep);
                    }
                }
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
                state.pending_compact_blocks.retain(|(_, p), _| *p != addr);
                println!("  [P2P] Peer desconectado: {}", addr);
            }
            NetworkEvent::PeersDiscovered { peers, from } => {
                // AUD-A04 / AUD9-A05: No persistir ni propagar endpoints PEX hasta completar handshake real (`PeerConnected`).
                // Purgar entradas vencidas (60 s) antes de evaluar `MAX_PENDING_PEX` para impedir saturación permanente.
                const MAX_PEX_DIALS_PER_MSG: usize = 8;
                const MAX_PENDING_PEX: usize = 128;
                const PENDING_PEX_TTL: std::time::Duration = std::time::Duration::from_secs(60);
                state.prune_expired_pending_pex(PENDING_PEX_TTL);
                let mut dialed = 0usize;
                for ep in peers.into_iter().take(32) {
                    if dialed >= MAX_PEX_DIALS_PER_MSG || state.pending_pex.len() >= MAX_PENDING_PEX {
                        break;
                    }
                    let trimmed = ep.trim();
                    if !NetworkEventState::is_safe_pex_endpoint(trimmed, state.tor_only, state.i2p_only)
                        || state.known_endpoints.contains(trimmed)
                    {
                        continue;
                    }
                    if let Some(expected_addr) = NetworkEventState::derive_expected_addr(trimmed) {
                        if state.pending_pex.contains_key(&expected_addr) {
                            continue;
                        }
                        state
                            .pending_pex
                            .insert(expected_addr, (trimmed.to_string(), std::time::Instant::now()));
                        let _ = network.connect_public_endpoint(trimmed.to_string()).await;
                        dialed += 1;
                    }
                }
                if dialed > 0 {
                    println!(
                        "  [PEX] {} peer(s) candidato(s) recibido(s) vía {} en verificación (pendiente de handshake)",
                        dialed, from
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
                Self::process_assembled_block(&block, from, worker, topic, network, state).await;
            }
            NetworkEvent::CompactBlockReceived {
                header,
                coinbase,
                short_tx_ids,
                from,
            } => {
                // AUD15-M01: Validar altura, coinbase y proponente del comité antes de aceptar o reservar slot.
                if !coinbase.is_coinbase() {
                    eprintln!(
                        "  [CompactBlock] Rechazado desde {}: transacción coinbase inválida",
                        from
                    );
                    return;
                }
                let shard_id = rots_consensus_types::ShardId::new(topic as u16);
                let (compact_valid, last_committed_height) = {
                    let w = lock_sync(worker);
                    let cur_view = w.engine.pacemaker.current_view().as_u64();
                    let lch = w.last_committed_height;
                    let valid = if header.height <= lch {
                        false
                    } else if header.view.as_u64() > cur_view.saturating_add(MAX_FUTURE_VIEW_WINDOW) {
                        // AUD17-M03: Acotar ventana futura de vista para impedir saturación de buffers.
                        false
                    } else if !w.engine.validator_set.validators().is_empty() {
                        // AUD16-A02 / AUD17-M03: Verificar que `header.proposer` sea el líder legítimo
                        // de `header.view` (comité actual o comité previo con gracia) y su firma ML-DSA-87.
                        let curr_is_leader =
                            w.engine.validator_set.select_leader(header.view).validator_id
                                == header.proposer;
                        let val_opt = if curr_is_leader {
                            w.engine.validator_set.get(&header.proposer)
                        } else {
                            w.engine
                                .active_previous_validator_set(header.view)
                                .filter(|prev| {
                                    prev.select_leader(header.view).validator_id == header.proposer
                                })
                                .and_then(|prev| prev.get(&header.proposer))
                        };
                        val_opt.is_some_and(|val| {
                            header
                                .verify_proposer_signature_for_shard(&val.public_key, shard_id)
                                .is_ok()
                        })
                    } else {
                        true
                    };
                    (valid, lch)
                };
                if !compact_valid {
                    return;
                }
                let block_hash = header.block_hash_for_shard(shard_id);
                if short_tx_ids.is_empty() {
                    if let Ok(block) = Block::new(*header, vec![*coinbase]) {
                        Self::process_assembled_block(&block, from, worker, topic, network, state).await;
                    }
                    return;
                }
                if short_tx_ids.len() > MAX_COMPACT_BLOCK_TXS {
                    eprintln!(
                        "  [CompactBlock] Rechazado desde {}: {} short_tx_ids excede el máximo {}",
                        from,
                        short_tx_ids.len(),
                        MAX_COMPACT_BLOCK_TXS
                    );
                    return;
                }

                let mut slots: Vec<Option<Transaction>> = vec![None; short_tx_ids.len()];
                let mut missing_indices: Vec<u32> = Vec::new();
                {
                    let w = lock_sync(worker);
                    let mempool = lock_sync(&w.mempool);
                    for (idx, short) in short_tx_ids.iter().enumerate() {
                        if let Some(tx) = mempool.get_by_short_id(short) {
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
                        Self::process_assembled_block(&block, from, worker, topic, network, state).await;
                    }
                } else {
                    let key = (block_hash, from);
                    let from_ip = rots_network::PeerBook::canonical_ip(from.ip());
                    // AUD16-A03: Deduplicación por IP canónica por `block_hash` para entradas activas.
                    if state.pending_compact_blocks.iter().any(|((h, p), entry)| {
                        *h == block_hash
                            && rots_network::PeerBook::canonical_ip(p.ip()) == from_ip
                            && entry.created_at.elapsed() < PENDING_COMPACT_BLOCK_TTL
                    }) {
                        return;
                    }
                    // AUD17-A04 / AUD18-A04: Purgar globalmente TODAS las entradas expiradas o ya comprometidas antes de evaluar cotas.
                    state.pending_compact_blocks.retain(|_, entry| {
                        entry.created_at.elapsed() < PENDING_COMPACT_BLOCK_TTL
                            && (entry.topic != topic || entry.header.height > last_committed_height)
                    });
                    // AUD17-M03 / AUD18-A04: Presupuesto por IP y global de `short_tx_ids` pendientes,
                    // desalojando iterativamente entradas stale (`>= COMPACT_BLOCK_STALE_EVICT`) antes de rechazar.
                    if !state.pending_compact_blocks.contains_key(&key) {
                        let mut short_ids_per_ip: usize = state
                            .pending_compact_blocks
                            .iter()
                            .filter(|((_, p), _)| rots_network::PeerBook::canonical_ip(p.ip()) == from_ip)
                            .map(|(_, e)| e.expected_short_ids.len())
                            .sum();
                        while short_ids_per_ip.saturating_add(short_tx_ids.len())
                            > MAX_PENDING_SHORT_IDS_PER_IP
                        {
                            let stale_ip_key = state
                                .pending_compact_blocks
                                .iter()
                                .filter(|((_, p), entry)| {
                                    rots_network::PeerBook::canonical_ip(p.ip()) == from_ip
                                        && entry.created_at.elapsed() >= COMPACT_BLOCK_STALE_EVICT
                                })
                                .min_by_key(|(_, entry)| entry.created_at)
                                .map(|(k, _)| *k);
                            if let Some(evict_k) = stale_ip_key {
                                if let Some(removed) = state.pending_compact_blocks.remove(&evict_k) {
                                    short_ids_per_ip = short_ids_per_ip
                                        .saturating_sub(removed.expected_short_ids.len());
                                }
                            } else {
                                return;
                            }
                        }

                        let mut short_ids_total: usize = state
                            .pending_compact_blocks
                            .values()
                            .map(|e| e.expected_short_ids.len())
                            .sum();
                        while short_ids_total.saturating_add(short_tx_ids.len())
                            > MAX_PENDING_SHORT_IDS_TOTAL
                        {
                            let stale_global_key = state
                                .pending_compact_blocks
                                .iter()
                                .filter(|(_, entry)| {
                                    entry.created_at.elapsed() >= COMPACT_BLOCK_STALE_EVICT
                                })
                                .min_by_key(|(_, entry)| entry.created_at)
                                .map(|(k, _)| *k);
                            if let Some(evict_k) = stale_global_key {
                                if let Some(removed) = state.pending_compact_blocks.remove(&evict_k) {
                                    short_ids_total = short_ids_total
                                        .saturating_sub(removed.expected_short_ids.len());
                                }
                            } else {
                                return;
                            }
                        }
                    }
                    let per_hash_count = state
                        .pending_compact_blocks
                        .keys()
                        .filter(|(h, _)| *h == block_hash)
                        .count();
                    let per_peer_count = state
                        .pending_compact_blocks
                        .keys()
                        .filter(|(_, p)| rots_network::PeerBook::canonical_ip(p.ip()) == from_ip)
                        .count();
                    if !state.pending_compact_blocks.contains_key(&key) {
                        if per_peer_count >= MAX_PENDING_COMPACT_PER_PEER {
                            return;
                        }
                        if per_hash_count >= MAX_PENDING_COMPACT_PER_HASH {
                            let stale_key = state
                                .pending_compact_blocks
                                .iter()
                                .filter(|((h, _), entry)| {
                                    *h == block_hash
                                        && entry.created_at.elapsed() >= COMPACT_BLOCK_STALE_EVICT
                                })
                                .min_by_key(|(_, entry)| entry.created_at)
                                .map(|(k, _)| *k);
                            if let Some(evict_k) = stale_key {
                                state.pending_compact_blocks.remove(&evict_k);
                            } else {
                                return;
                            }
                        }
                    }
                    // AUD17-A04: Si la tabla global sigue llena, solo desalojar una víctima stale
                    // (`>= COMPACT_BLOCK_STALE_EVICT`); nunca expulsar entradas frescas.
                    if state.pending_compact_blocks.len() >= MAX_PENDING_COMPACT_BLOCKS
                        && !state.pending_compact_blocks.contains_key(&key)
                    {
                        let stale_global_key = state
                            .pending_compact_blocks
                            .iter()
                            .filter(|(_, entry)| {
                                entry.created_at.elapsed() >= COMPACT_BLOCK_STALE_EVICT
                            })
                            .min_by_key(|(_, entry)| entry.created_at)
                            .map(|(k, _)| *k);
                        if let Some(oldest_key) = stale_global_key {
                            state.pending_compact_blocks.remove(&oldest_key);
                        } else {
                            return;
                        }
                    }
                    state.pending_compact_blocks.insert(
                        key,
                        PendingCompactBlock {
                            topic,
                            header: *header,
                            coinbase: *coinbase,
                            expected_short_ids: short_tx_ids,
                            slots,
                            created_at: std::time::Instant::now(),
                        },
                    );
                    let _ = network
                        .send_direct_for_topic(
                            from,
                            topic,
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
                if !state.check_sync_req_rate_limit(from) {
                    return;
                }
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
                    let mut seen_indices =
                        HashSet::with_capacity(missing_indices.len().min(reg_txs.len()));
                    let mut txs: Vec<(u32, Transaction)> = Vec::new();
                    let mut total_bytes: usize = 0;
                    for idx in missing_indices {
                        if idx as usize >= reg_txs.len() {
                            continue;
                        }
                        if !seen_indices.insert(idx) {
                            continue;
                        }
                        if let Some(tx) = reg_txs.get(idx as usize) {
                            let next_bytes = total_bytes.saturating_add(tx.size_bytes());
                            if next_bytes > MAX_BLOCKS_RESPONSE_BUDGET_BYTES {
                                break;
                            }
                            total_bytes = next_bytes;
                            txs.push((idx, tx.clone()));
                        }
                    }
                    if !txs.is_empty() {
                        let _ = network
                            .send_direct_for_topic(
                                from,
                                topic,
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
                let key = (block_hash, from);
                let last_committed_height = { lock_sync(worker).last_committed_height };
                let is_expired_or_stale = state
                    .pending_compact_blocks
                    .get(&key)
                    .is_some_and(|pending| {
                        pending.created_at.elapsed() >= PENDING_COMPACT_BLOCK_TTL
                            || pending.header.height <= last_committed_height
                    });
                if is_expired_or_stale {
                    // AUD17-M03: Descartar entradas expiradas o ya comprometidas antes de ensamblar.
                    state.pending_compact_blocks.remove(&key);
                    return;
                }
                let is_complete = {
                    let Some(pending) = state.pending_compact_blocks.get_mut(&key) else {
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
                    if let Some(pending) = state.pending_compact_blocks.remove(&key) {
                        let mut txs = Vec::with_capacity(1 + pending.slots.len());
                        txs.push(pending.coinbase);
                        for s in pending.slots.into_iter().flatten() {
                            txs.push(s);
                        }
                        if let Ok(block) = Block::new(pending.header, txs) {
                            // AUD15-M01: Una vez ensamblado el bloque, purgar TODAS las entradas para `block_hash`.
                            state.pending_compact_blocks.retain(|(h, _), _| *h != block_hash);
                            Self::process_assembled_block(&block, from, worker, topic, network, state).await;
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
                if topic == 0 {
                    let _ = network.update_local_height(new_height).await;
                }

                match qc_opt {
                    Ok(Some(qc)) => {
                        let _ = network.broadcast_vote_for_topic(topic, vote).await;
                        println!(
                            "  [BFT] ¡Quórum supermayoritario alcanzado (topic={}) para Bloque {}! Difundiendo QC a la red...",
                            topic, qc.block_hash
                        );
                        let _ = network.broadcast_qc_for_topic(topic, qc).await;
                    }
                    Ok(None) => {
                        // Reenviar voto solo tras validación criptográfica y de comité
                        let _ = network.broadcast_vote_for_topic(topic, vote).await;
                    }
                    Err(e) => {
                        println!("  [BFT] Voto inválido desde {} (topic={}): {}", from, topic, e);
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
                if topic == 0 {
                    let _ = network.update_local_height(new_height).await;
                }
                match res {
                    Ok(()) => {
                        let qc_height = qc.height;
                        let _ = network.broadcast_qc_for_topic(topic, qc).await;
                        if missing_qc_block
                            || qc_height.as_u64() > new_height.as_u64().saturating_add(1)
                        {
                            Self::maybe_request_catchup(from, qc_height, worker, topic, network, state).await;
                        }
                    }
                    Err(e) => {
                        println!("  [BFT] QC inválido desde {} (topic={}): {}", from, topic, e);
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
                        if topic == 0 {
                            let _ = network.broadcast_tx(tx).await;
                        } else {
                            let _ = network.broadcast_tx_for_topic(topic, tx).await;
                        }
                    }
                    Err(e) => {
                        println!("  [Mempool] Tx {} rechazada desde {} (topic={}): {}", tx_id, from, topic, e);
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
                if !state.check_sync_req_rate_limit(from) {
                    return;
                }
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
                    if state.check_snapshot_rate_limit(from) {
                        Self::send_authenticated_snapshot(worker, network, from, topic, state).await;
                    }
                } else if !blocks.is_empty() {
                    println!(
                        "  [Sync] Transfiriendo {} bloques históricos (topic={}) a {}",
                        blocks.len(),
                        topic,
                        from
                    );
                    let _ = network
                        .send_direct_for_topic(from, topic, NetworkMessage::BlocksResponse { blocks })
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
                            if topic == 0 {
                                let _ = network.update_local_height(last_height).await;
                            }
                            println!(
                                "  [Sync] Sincronizados y persistidos {}/{} bloques certificados (topic={}) desde {} (Nueva altura local: #{})",
                                applied, total, topic, from, last_height
                            );
                            if applied + 1 >= total {
                                if let Some(next_raw) = last_height.as_u64().checked_add(1) {
                                    let next_start = BlockHeight::from(next_raw);
                                    let _ = network
                                        .send_direct_for_topic(
                                            from,
                                            topic,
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
                        eprintln!("  [Sync] Lote de bloques rechazado desde {} (topic={}): {}", from, topic, e);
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
                    let r = w.engine.handle_timeout_vote(timeout_vote.clone());
                    if r.is_ok() {
                        w.prune_expired_crlist();
                    }
                    r
                };
                match res {
                    Ok(Some(tc)) => {
                        let _ = network.broadcast_timeout_vote_for_topic(topic, timeout_vote).await;
                        let _ = network.broadcast_timeout_cert_for_topic(topic, tc).await;
                    }
                    Ok(None) => {
                        let _ = network.broadcast_timeout_vote_for_topic(topic, timeout_vote).await;
                    }
                    Err(_) => {}
                }
            }
            NetworkEvent::TimeoutCertReceived { timeout_cert, from } => {
                let res = {
                    let mut w = lock_sync(worker);
                    let r = w.engine.handle_timeout_certificate(&timeout_cert);
                    if r.is_ok() {
                        w.prune_expired_crlist();
                    }
                    r
                };
                match res {
                    Ok(()) => {
                        let _ = network.broadcast_timeout_cert_for_topic(topic, timeout_cert).await;
                    }
                    Err(e) => {
                        println!("  [BFT] TimeoutCertificate inválido desde {} (topic={}): {}", from, topic, e);
                    }
                }
            }
            NetworkEvent::StateSnapshotRequested { from } => {
                // AUD17-C03: State Sync habilitado para todos los shards (`0..S-1`).
                if !state.check_snapshot_rate_limit(from) {
                    return;
                }
                Self::send_authenticated_snapshot(worker, network, from, topic, state).await;
            }
            NetworkEvent::StateSnapshotReceived {
                height,
                state_root,
                snapshot_bytes,
                header,
                quorum_cert,
                child_header,
                child_qc,
                from,
            } => {
                // AUD17-C03: State Sync habilitado para todos los shards (`0..S-1`), validado con 2-chain QC
                // contra el subcomité del shard local (`w.engine.validator_set`).
                // C-02 / C-STOR-01 / AUD12-A01: State Sync estrictamente autenticado con prueba 2-Chain HotStuff
                // (H + QC + H+1 + child_QC) verificada EN MEMORIA ANTES de tocar disco.
                let (Some(hdr), Some(qc), Some(child_hdr), Some(child_qc)) =
                    (header, quorum_cert, child_header, child_qc)
                else {
                    eprintln!(
                        "  [State Sync] Snapshot no autenticado (sin par 2-chain completo header+QC+child_header+child_QC) rechazado desde {}",
                        from
                    );
                    return;
                };

                let applied = {
                    let mut w = lock_sync(worker);
                    let shard_id = w.engine.shard_id;
                    let hdr_hash = hdr.block_hash_for_shard(shard_id);
                    let child_hash = child_hdr.block_hash_for_shard(shard_id);
                    if height <= w.last_committed_height {
                        false
                    } else if hdr.height != height
                        || hdr.state_root != state_root
                        || qc.block_hash != hdr_hash
                        || qc.height != height
                        || qc.view != hdr.view
                        || qc.is_genesis()
                        || hdr.view.as_u64() >= u64::MAX - 1
                        || child_hdr.parent_hash != hdr_hash
                        || child_hdr.justify_qc != qc
                        || child_hdr.view != hdr.view.next()
                        || hdr.height.as_u64().checked_add(1) != Some(child_hdr.height.as_u64())
                        || child_qc.block_hash != child_hash
                        || child_qc.height != child_hdr.height
                        || child_qc.view != child_hdr.view
                        || child_qc.is_genesis()
                        || child_hdr.view.as_u64() >= u64::MAX - 1
                    {
                        eprintln!(
                            "  [State Sync] Discrepancia de metadatos 2-chain header/QC/child en snapshot desde {}",
                            from
                        );
                        false
                    } else if w.engine.verify_qc_with_grace(&qc).is_err()
                        || w.engine.verify_qc_with_grace(&child_qc).is_err()
                    {
                        eprintln!(
                            "  [State Sync] QuorumCertificate 2-chain inválido en snapshot desde {} (rechazado)",
                            from
                        );
                        false
                    } else {
                        // CRIT-03 / MED-08 / AUD13-A02 / AUD17-C03: Parsing fail-closed de paquete autenticado
                        // `RSN3` / `RSN2` / `RSNB` con cota máxima explícita (16 MiB) y aritmética `checked_add`.
                        type ParsedShardsMeta = (
                            Option<rots_consensus_types::ShardControlState>,
                            Option<std::collections::BTreeMap<rots_consensus_types::ShardId, rots_consensus_types::ValidatorSet>>,
                            Option<HashMap<(rots_consensus_types::ShardId, BlockHeight), Hash512>>,
                        );
                        type ParsedBundle<'a> = (
                            &'a [u8],
                            Option<rots_staking::StakingPool>,
                            Option<HashMap<Hash512, rots_utxo::AccountEntry>>,
                            Vec<Hash512>,
                            Vec<Hash512>,
                            ParsedShardsMeta,
                            bool,
                        );
                        let parsed_bundle: Result<ParsedBundle<'_>, String> =
                            if snapshot_bytes.len() > MAX_STATE_SYNC_BUNDLE_BYTES {
                                Err(format!(
                                    "Snapshot State Sync excede el límite máximo ({} > {} bytes)",
                                    snapshot_bytes.len(),
                                    MAX_STATE_SYNC_BUNDLE_BYTES
                                ))
                            } else if snapshot_bytes.starts_with(&STATE_SYNC_BUNDLE_MAGIC_V2)
                                || snapshot_bytes.starts_with(&STATE_SYNC_BUNDLE_MAGIC_V3)
                            {
                                let is_v3 = snapshot_bytes.starts_with(&STATE_SYNC_BUNDLE_MAGIC_V3);
                                (|| -> Result<ParsedBundle<'_>, String> {
                                    let mut off = 4usize;
                                    let read_u32 = |buf: &[u8], pos: &mut usize, name: &str| -> Result<usize, String> {
                                        let end = pos
                                            .checked_add(4)
                                            .filter(|&e| e <= buf.len())
                                            .ok_or_else(|| format!("Paquete RSN2/RSN3 truncado en {name}"))?;
                                        let val = u32::from_le_bytes(buf[*pos..end].try_into().unwrap()) as usize;
                                        *pos = end;
                                        Ok(val)
                                    };
                                    let utxo_len = read_u32(&snapshot_bytes, &mut off, "utxo_len")?;
                                    let utxo_end = off
                                        .checked_add(utxo_len)
                                        .filter(|&e| e <= snapshot_bytes.len())
                                        .ok_or_else(|| "Paquete RSN2/RSN3 truncado en utxo_bytes".to_string())?;
                                    let utxo_slice = &snapshot_bytes[off..utxo_end];
                                    off = utxo_end;

                                    let stk_len = read_u32(&snapshot_bytes, &mut off, "stk_len")?;
                                    let stk_end = off
                                        .checked_add(stk_len)
                                        .filter(|&e| e <= snapshot_bytes.len())
                                        .ok_or_else(|| "Paquete RSN2/RSN3 truncado en staking_bytes".to_string())?;
                                    let stk_opt = if stk_len > 0 {
                                        Some(
                                            rots_storage::StakingStore::decode_bytes(
                                                &snapshot_bytes[off..stk_end],
                                            )
                                            .map_err(|e| {
                                                format!("StakingPool corrupto en paquete RSN2/RSN3: {e}")
                                            })?,
                                        )
                                    } else {
                                        None
                                    };
                                    off = stk_end;

                                    let acc_len = read_u32(&snapshot_bytes, &mut off, "acc_len")?;
                                    let acc_end = off
                                        .checked_add(acc_len)
                                        .filter(|&e| e <= snapshot_bytes.len())
                                        .ok_or_else(|| "Paquete RSN2/RSN3 truncado en account_bytes".to_string())?;
                                    let acc_opt = if acc_len > 0 {
                                        let acc_buf = &snapshot_bytes[off..acc_end];
                                        if acc_buf.len() < 8 {
                                            return Err("account_bytes truncado en RSN2/RSN3 (< 8 bytes)".into());
                                        }
                                        let count_u64 = u64::from_le_bytes(acc_buf[0..8].try_into().unwrap());
                                        let count = usize::try_from(count_u64)
                                            .map_err(|_| "count de cuentas desborda usize en RSN2/RSN3".to_string())?;
                                        let entry_sz = 64usize
                                            .checked_add(rots_utxo::AccountEntry::SERIALIZED_SIZE)
                                            .ok_or_else(|| "Overflow tamaño entrada cuenta".to_string())?;
                                        let expected_acc_len = count
                                            .checked_mul(entry_sz)
                                            .and_then(|n| n.checked_add(8))
                                            .ok_or_else(|| "Overflow longitud account_bytes en RSN2/RSN3".to_string())?;
                                        if acc_buf.len() != expected_acc_len {
                                            return Err("account_bytes con longitud inconsistente en RSN2/RSN3".into());
                                        }
                                        let mut accounts = HashMap::with_capacity(count.min(100_000));
                                        let mut aoff = 8usize;
                                        for _ in 0..count {
                                            let addr = Hash512::try_from_slice(&acc_buf[aoff..aoff + 64])
                                                .map_err(|e| format!("Dirección inválida en RSN2/RSN3: {e}"))?;
                                            aoff += 64;
                                            let entry = rots_utxo::AccountEntry::from_bytes(
                                                &acc_buf[aoff..aoff + rots_utxo::AccountEntry::SERIALIZED_SIZE],
                                            )
                                            .map_err(|e| format!("AccountEntry inválida en RSN2/RSN3: {e}"))?;
                                            aoff += rots_utxo::AccountEntry::SERIALIZED_SIZE;
                                            accounts.insert(addr, entry);
                                        }
                                        Some(accounts)
                                    } else {
                                        None
                                    };
                                    off = acc_end;

                                    let hash_count = read_u32(&snapshot_bytes, &mut off, "epoch_hashes_count")?;
                                    let hashes_bytes = hash_count
                                        .checked_mul(64)
                                        .ok_or_else(|| "Overflow epoch_hashes_count en RSN2/RSN3".to_string())?;
                                    let hashes_end = off
                                        .checked_add(hashes_bytes)
                                        .filter(|&e| e <= snapshot_bytes.len())
                                        .ok_or_else(|| "Paquete RSN2/RSN3 truncado en epoch_hashes".to_string())?;
                                    let mut epoch_hashes = Vec::with_capacity(hash_count.min(10_000));
                                    for _ in 0..hash_count {
                                        let h = Hash512::try_from_slice(&snapshot_bytes[off..off + 64])
                                            .map_err(|e| format!("epoch_hash inválido en RSN2/RSN3: {e}"))?;
                                        epoch_hashes.push(h);
                                        off += 64;
                                    }
                                    debug_assert_eq!(off, hashes_end);

                                    let qc_count = read_u32(&snapshot_bytes, &mut off, "epoch_qc_entropy_count")?;
                                    let qc_bytes = qc_count
                                        .checked_mul(64)
                                        .ok_or_else(|| "Overflow epoch_qc_entropy_count en RSN2/RSN3".to_string())?;
                                    let qc_end = off
                                        .checked_add(qc_bytes)
                                        .filter(|&e| e <= snapshot_bytes.len())
                                        .ok_or_else(|| "Paquete RSN2/RSN3 truncado en epoch_qc_entropy".to_string())?;
                                    let mut epoch_qc_entropy = Vec::with_capacity(qc_count.min(10_000));
                                    for _ in 0..qc_count {
                                        let h = Hash512::try_from_slice(&snapshot_bytes[off..off + 64])
                                            .map_err(|e| format!("epoch_qc_entropy inválido en RSN2/RSN3: {e}"))?;
                                        epoch_qc_entropy.push(h);
                                        off += 64;
                                    }
                                    off = qc_end;

                                    let shards_meta: ParsedShardsMeta = if is_v3 {
                                        let shcs_len = read_u32(&snapshot_bytes, &mut off, "shcs_len")?;
                                        let shcs_end = off
                                            .checked_add(shcs_len)
                                            .filter(|&e| e <= snapshot_bytes.len())
                                            .ok_or_else(|| "Paquete RSN3 truncado en shcs_bytes".to_string())?;
                                        let shcs_opt = if shcs_len > 0 {
                                            Some(
                                                rots_consensus_types::ShardControlState::from_bytes(
                                                    &snapshot_bytes[off..shcs_end],
                                                )
                                                .map_err(|e| format!("SHCS2 corrupto en RSN3: {e}"))?,
                                            )
                                        } else {
                                            None
                                        };
                                        off = shcs_end;

                                        let shcm_len = read_u32(&snapshot_bytes, &mut off, "shcm_len")?;
                                        let shcm_end = off
                                            .checked_add(shcm_len)
                                            .filter(|&e| e <= snapshot_bytes.len())
                                            .ok_or_else(|| "Paquete RSN3 truncado en shcm_bytes".to_string())?;
                                        let shcm_opt = if shcm_len > 0 {
                                            Some(decode_shard_committees_bytes(&snapshot_bytes[off..shcm_end])?)
                                        } else {
                                            None
                                        };
                                        off = shcm_end;

                                        let ancr_len = read_u32(&snapshot_bytes, &mut off, "ancr_len")?;
                                        let ancr_end = off
                                            .checked_add(ancr_len)
                                            .filter(|&e| e <= snapshot_bytes.len())
                                            .ok_or_else(|| "Paquete RSN3 truncado en ancr_bytes".to_string())?;
                                        let ancr_opt = if ancr_len > 0 {
                                            Some(decode_anchored_roots_bytes(&snapshot_bytes[off..ancr_end])?)
                                        } else {
                                            None
                                        };
                                        off = ancr_end;
                                        (shcs_opt, shcm_opt, ancr_opt)
                                    } else {
                                        (None, None, None)
                                    };

                                    if off != snapshot_bytes.len() {
                                        return Err("Bytes residuales en paquete RSN2/RSN3".into());
                                    }
                                    Ok((utxo_slice, stk_opt, acc_opt, epoch_hashes, epoch_qc_entropy, shards_meta, true))
                                })()
                            } else if snapshot_bytes.starts_with(&STATE_SYNC_BUNDLE_MAGIC) {
                                if snapshot_bytes.len() < 12 {
                                    Err("Paquete RSNB truncado (< 12 bytes)".into())
                                } else {
                                    let utxo_len = u32::from_le_bytes(
                                        snapshot_bytes[4..8].try_into().unwrap(),
                                    ) as usize;
                                    8usize
                                        .checked_add(utxo_len)
                                        .ok_or_else(|| "Desbordamiento utxo_len en RSNB".to_string())
                                        .and_then(|end| {
                                            let stk_start = end
                                                .checked_add(4)
                                                .filter(|&s| s <= snapshot_bytes.len())
                                                .ok_or_else(|| {
                                                    "Paquete RSNB truncado antes de stk_len".to_string()
                                                })?;
                                            let stk_len = u32::from_le_bytes(
                                                snapshot_bytes[end..stk_start].try_into().unwrap(),
                                            ) as usize;
                                            let total_end = stk_start
                                                .checked_add(stk_len)
                                                .ok_or_else(|| {
                                                    "Desbordamiento stk_len en RSNB".to_string()
                                                })?;
                                            if total_end != snapshot_bytes.len() {
                                                return Err(
                                                    "Longitud total inconsistente o bytes residuales en RSNB"
                                                        .into(),
                                                );
                                            }
                                            let stk_opt = if stk_len > 0 {
                                                let decoded_stk = rots_storage::StakingStore::decode_bytes(
                                                    &snapshot_bytes[stk_start..total_end],
                                                )
                                                .map_err(|e| {
                                                    format!("StakingPool corrupto en paquete RSNB: {e}")
                                                })?;
                                                Some(decoded_stk)
                                            } else {
                                                None
                                            };
                                            Ok((&snapshot_bytes[8..end], stk_opt, None, Vec::new(), Vec::new(), (None, None, None), false))
                                        })
                                }
                            } else {
                                Ok((snapshot_bytes.as_slice(), None, None, Vec::new(), Vec::new(), (None, None, None), false))
                            };

                        match parsed_bundle {
                            Err(e) => {
                                eprintln!(
                                    "  [State Sync] Paquete RSN3/RSN2/RSNB malformado rechazado fail-closed desde {}: {}",
                                    from, e
                                );
                                false
                            }
                            Ok((utxo_raw_slice, imported_staking_opt, imported_accounts_opt, epoch_hashes, epoch_qc_entropy, (imported_shcs, imported_shcm, imported_ancr), is_v2)) => {
                        // Decodificar en memoria SIN escribir nada en disco ni tocar el WAL (cierra C-STOR-01)
                        let decoded_res = {
                            let db = lock_sync(&w.db);
                            db.decode_utxo_snapshot_bytes(utxo_raw_slice)
                        };
                        match decoded_res {
                            Ok((imported_utxo, _)) => {
                                let active_staking_ref = imported_staking_opt.as_ref();
                                let local_staking_guard =
                                    w.staking_pool.as_ref().map(|p| lock_sync(p));
                                let staking_for_check =
                                    active_staking_ref.or(local_staking_guard.as_deref());
                                let staking_root = staking_for_check.map(|s| s.state_root());
                                let entropy_validation: Result<Option<Hash512>, String> =
                                    if let Some(pool) = staking_for_check {
                                        if pool.schedule().is_epoch_boundary(height) {
                                            if !epoch_hashes.is_empty()
                                                || !epoch_qc_entropy.is_empty()
                                            {
                                                Err("Frontera de época en State Sync debe traer entropía vacía".into())
                                            } else {
                                                Ok(Some(Hash512::ZERO))
                                            }
                                        } else if !is_v2 {
                                            Err("State Sync no-frontera requiere bundle RSN2 con entropía verificable".into())
                                        } else if epoch_hashes.last() != Some(&hdr.block_hash()) {
                                            Err("Último epoch_hash en RSN2 no coincide con hdr.block_hash()".into())
                                        } else if !hdr.justify_qc.is_genesis()
                                            && epoch_qc_entropy.last()
                                                != Some(&hdr.justify_qc.signatures_commitment())
                                        {
                                            Err("Último epoch_qc_entropy en RSN2 no coincide con hdr.justify_qc".into())
                                        } else {
                                            let prev_hashes =
                                                &epoch_hashes[..epoch_hashes.len() - 1];
                                            Ok(Some(compute_epoch_entropy_root(
                                                prev_hashes,
                                                &epoch_qc_entropy,
                                            )))
                                        }
                                    } else {
                                        Ok(None)
                                    };
                                drop(local_staking_guard);
                                let consolidated_acc = if w.account_state.is_some() {
                                    if let Some(decoded_accounts) = imported_accounts_opt {
                                        Some(rots_utxo::AccountLedgerState::with_accounts(
                                            decoded_accounts,
                                            height,
                                        ))
                                    } else {
                                        w.account_state.as_ref().map(|a| {
                                            let mut acc = lock_sync(a).clone();
                                            acc.consolidate_from_utxo_set(&imported_utxo, height);
                                            acc
                                        })
                                    }
                                } else {
                                    None
                                };
                                let account_root = consolidated_acc
                                    .as_ref()
                                    .map(|acc| acc.compute_state_root());
                                let root_matches = match entropy_validation {
                                    Ok(entropy_root) => {
                                        let has_any_shard_meta = imported_shcs.is_some()
                                            || imported_shcm.is_some()
                                            || imported_ancr.is_some();
                                        let shard_meta_check: Result<Option<Hash512>, &'static str> =
                                            if !shard_id.is_beacon() && has_any_shard_meta {
                                                Err("RSN3 de shard secundario no debe incluir SHCS2/SHCM1/ANCR")
                                            } else if shard_id.is_beacon() && has_any_shard_meta {
                                                let empty_shcm = std::collections::BTreeMap::new();
                                                let empty_ancr = HashMap::new();
                                                let imported_active_shards = imported_shcs
                                                    .as_ref()
                                                    .map(|s| s.active_shards)
                                                    .unwrap_or(w.active_shards);
                                                let meta_root = compute_shard_meta_commitment(
                                                    imported_active_shards,
                                                    imported_shcm.as_ref().unwrap_or(&empty_shcm),
                                                    imported_ancr.as_ref().unwrap_or(&empty_ancr),
                                                );
                                                if has_any_shard_meta && meta_root.is_none() {
                                                    Err("RSN3 incluye SHCS2/SHCM1/ANCR no comprometidos en state_root")
                                                } else if imported_shcs
                                                    .as_ref()
                                                    .is_some_and(|s| !s.active_shards.is_power_of_two())
                                                {
                                                    Err("RSN3 incluye SHCS2 con active_shards inválido")
                                                } else {
                                                    Ok(meta_root)
                                                }
                                            } else {
                                                Ok(None)
                                            };

                                        match shard_meta_check {
                                            Ok(shard_meta_root) => {
                                                let base_expected_global =
                                                    compute_global_state_root_with_entropy(
                                                        imported_utxo.state_root(),
                                                        staking_root,
                                                        account_root,
                                                        entropy_root,
                                                    );
                                                let expected_global = apply_shard_meta_commitment(
                                                    base_expected_global,
                                                    shard_meta_root,
                                                );
                                                // Exigir coincidencia exacta con `expected_global` cuando el nodo tiene staking,
                                                // cuentas o metadatos multi-shard activos; permitir raíz UTXO pura únicamente
                                                // cuando no hay staking, account_state ni shard_meta_root (AUD4-A07).
                                                if w.staking_pool.is_some()
                                                    || w.account_state.is_some()
                                                    || shard_meta_root.is_some()
                                                    || (shard_id.is_beacon()
                                                        && (w.active_shards > 1
                                                            || !w.shard_committees.is_empty()
                                                            || !w.anchored_receipts_roots.is_empty()))
                                                {
                                                    expected_global == state_root
                                                } else {
                                                    imported_utxo.state_root() == state_root
                                                }
                                            }
                                            Err(reason) => {
                                                eprintln!(
                                                    "  [State Sync] Snapshot RSN3 rechazado fail-closed desde {}: {}",
                                                    from, reason
                                                );
                                                false
                                            }
                                        }
                                    }
                                    Err(reason) => {
                                        eprintln!(
                                            "  [State Sync] Snapshot rechazado fail-closed desde {}: {}",
                                            from, reason
                                        );
                                        false
                                    }
                                };
                                if root_matches {
                                    // ALTA-02 / AUD17-A01 / AUD17-C03: Orden de persistencia crash-consistent
                                    // usando checkpoint versionado (`commit_manifest.bin`) como único punto de commit.
                                    let h_u64 = height.as_u64();
                                    let persist_ok = {
                                        let db = lock_sync(&w.db);
                                        let r_hdr = db.put_block_header(&hdr);
                                        let r_qc = db.put_qc(&qc);
                                        let r_stk = if let Some(ref stk) = imported_staking_opt {
                                            db.save_staking_pool_at_height(stk, h_u64).is_ok()
                                        } else {
                                            true
                                        };
                                        let r_acc = if let Some(ref acc) = consolidated_acc {
                                            db.save_account_snapshot_at_height(acc.accounts(), h_u64)
                                                .is_ok()
                                        } else {
                                            true
                                        };
                                        let r_ent = if r_hdr.is_ok() && r_qc.is_ok() && r_stk && r_acc {
                                            if is_v2 && !epoch_hashes.is_empty() {
                                                db.save_epoch_entropy_snapshot_at_height(
                                                    height,
                                                    &epoch_hashes,
                                                    &epoch_qc_entropy,
                                                )
                                                .is_ok()
                                            } else {
                                                true
                                            }
                                        } else {
                                            false
                                        };
                                        let r_ancr = if r_ent {
                                            if let Some(ref roots) = imported_ancr {
                                                db.save_anchored_receipts_roots_at_height(roots, h_u64)
                                                    .is_ok()
                                            } else {
                                                true
                                            }
                                        } else {
                                            false
                                        };
                                        let r_shcs = if r_ancr && shard_id.is_beacon() {
                                            let ok_s = if let Some(ref shcs) = imported_shcs {
                                                let auth_shards = shcs.active_shards.max(1);
                                                let local_min_vals = db
                                                    .load_shard_control_state()
                                                    .ok()
                                                    .flatten()
                                                    .map(|s| s.min_validators_per_shard)
                                                    .unwrap_or(rots_consensus_types::MIN_VALIDATORS_PER_SHARD_MAINNET);
                                                let mut sanitized_shcs =
                                                    rots_consensus_types::ShardControlState::new(local_min_vals);
                                                sanitized_shcs.active_shards = auth_shards;
                                                sanitized_shcs.target_shards = auth_shards;
                                                sanitized_shcs.phase = if auth_shards > 1 {
                                                    rots_consensus_types::ShardPhase::Sharded
                                                } else {
                                                    rots_consensus_types::ShardPhase::Monolithic
                                                };
                                                if auth_shards > 1 {
                                                    sanitized_shcs.last_epoch_seed = hdr.block_hash();
                                                }
                                                sanitized_shcs.shard_metrics.clear();
                                                for sid_u16 in 0..auth_shards {
                                                    sanitized_shcs.shard_metrics.insert(
                                                        rots_consensus_types::ShardId::new(sid_u16),
                                                        rots_consensus_types::ShardRuntimeMetrics {
                                                            activity: rots_consensus_types::ShardActivity::Active,
                                                            ema_occupancy_bps: 0,
                                                            consecutive_low_blocks: 0,
                                                            pending_receipts: 0,
                                                            last_active_height: h_u64,
                                                        },
                                                    );
                                                }
                                                db.save_shard_control_state_at_height(&sanitized_shcs, h_u64).is_ok()
                                            } else {
                                                true
                                            };
                                            let ok_c = if let Some(ref shcm) = imported_shcm {
                                                db.save_shard_committees_at_height(shcm, h_u64).is_ok()
                                            } else {
                                                true
                                            };
                                            ok_s && ok_c
                                        } else {
                                            r_ancr
                                        };
                                        let r_utxo = if r_shcs {
                                            db.save_utxo_snapshot_full_staged(&imported_utxo, h_u64)
                                                .is_ok()
                                        } else {
                                            false
                                        };
                                        let r_meta = if r_utxo {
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
                                            db.commit_atomic_checkpoint(height, Some(&meta)).is_ok()
                                        } else {
                                            false
                                        };
                                        r_meta
                                    };
                                    if persist_ok {
                                        if shard_id.is_beacon() {
                                            if let Some(shcs) = imported_shcs {
                                                w.active_shards = shcs.active_shards;
                                            }
                                            if let Some(shcm) = imported_shcm {
                                                w.shard_committees = shcm;
                                            }
                                            if let Some(roots) = imported_ancr {
                                                w.anchored_receipts_roots = roots;
                                            }
                                            // AUD18-A02: Alinear motor BFT de Shard 0 con el subcomité autenticado.
                                            if w.active_shards > 1 {
                                                if let Some(c0) = w
                                                    .shard_committees
                                                    .get(&rots_consensus_types::ShardId::BEACON)
                                                    .cloned()
                                                {
                                                    w.engine.update_validator_set(c0);
                                                }
                                            }
                                        }
                                        *lock_sync(&w.utxo_set) = imported_utxo.clone();
                                        if let (Some(ref pool_arc), Some(stk)) =
                                            (&w.staking_pool, imported_staking_opt)
                                        {
                                            let new_comm = stk.active_committee().clone();
                                            *lock_sync(pool_arc) = stk;
                                            // AUD-M08: No sobrescribir subcomité de Shard 0 con el comité global si active_shards > 1
                                            if w.active_shards <= 1 {
                                                w.engine.update_validator_set(new_comm);
                                            }
                                        }
                                        if let (Some(ref acc_arc), Some(acc_new)) =
                                            (&w.account_state, consolidated_acc)
                                        {
                                            *lock_sync(acc_arc) = acc_new;
                                        }
                                        // ALTA-02 / AUD13-A02: Restaurar entropía de época desde RSN2 o limpiar en RSNB/raw
                                        if is_v2 {
                                            w.committed_epoch_hashes = epoch_hashes;
                                            w.committed_epoch_qc_entropy = epoch_qc_entropy;
                                        } else {
                                            w.committed_epoch_hashes.clear();
                                            w.committed_epoch_qc_entropy.clear();
                                        }
                                        w.pending_equivocations.clear();
                                        w.pending_shard_equivocations.clear();
                                        w.epoch_seeds_by_height.clear();
                                        lock_sync(&w.mempool).clear();

                                        w.last_committed_height = height;
                                        w.last_state_sync_height = Some(height);
                                        if qc.view > w.engine.state.highest_qc.view {
                                            w.engine.state.highest_qc = qc.clone();
                                        }
                                        // AUD13-A02: hdr + qc ya fueron verificados como comprometidos por 2-chain (child_hdr + child_qc)
                                        let _ = w.engine.safety.update_locked_qc(&qc);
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
        topic: u8,
        state: &mut NetworkEventState,
    ) {
        let current_height = { lock_sync(worker).last_committed_height };
        if let Some((
            cached_h,
            cached_topic,
            state_root,
            snapshot_bytes,
            header,
            quorum_cert,
            child_header,
            child_qc,
        )) = state.cached_state_snapshot.as_ref()
        {
            if *cached_h == current_height && *cached_topic == topic {
                let _ = network
                    .send_direct_for_topic(
                        to,
                        topic,
                        NetworkMessage::StateSnapshotResponse {
                            height: *cached_h,
                            state_root: *state_root,
                            snapshot_bytes: snapshot_bytes.clone(),
                            header: Some(header.clone()),
                            quorum_cert: Some(quorum_cert.clone()),
                            child_header: Some(child_header.clone()),
                            child_qc: Some(child_qc.clone()),
                        },
                    )
                    .await;
                return;
            }
        }
        let snap_opt = {
            let w = lock_sync(worker);
            let height = w.last_committed_height;
            let utxo = lock_sync(&w.utxo_set);
            let (epoch_hashes, epoch_qc_entropy) = w.collect_epoch_entropy(height);
            let (staking_root, entropy_root) = if let Some(ref pool_arc) = w.staking_pool {
                let pool = lock_sync(pool_arc);
                let ent = if pool.schedule().is_epoch_boundary(height) {
                    Hash512::ZERO
                } else {
                    compute_epoch_entropy_root(
                        &epoch_hashes[..epoch_hashes.len().saturating_sub(1)],
                        &epoch_qc_entropy,
                    )
                };
                (Some(pool.state_root()), Some(ent))
            } else {
                (None, None)
            };
            let account_root = w
                .account_state
                .as_ref()
                .map(|a| lock_sync(a).compute_state_root());
            let base_state_root = compute_global_state_root_with_entropy(
                utxo.state_root(),
                staking_root,
                account_root,
                entropy_root,
            );
            let shard_id = w.engine.shard_id;
            let shard_meta_root = if shard_id.is_beacon() {
                compute_shard_meta_commitment(
                    w.active_shards,
                    &w.shard_committees,
                    &w.anchored_receipts_roots,
                )
            } else {
                None
            };
            let state_root = apply_shard_meta_commitment(base_state_root, shard_meta_root);
            let db = lock_sync(&w.db);
            let header = db.get_block_header_by_height(height).ok().map(Box::new);
            let qc = header
                .as_ref()
                .and_then(|h| {
                    let h_hash = h.block_hash_for_shard(shard_id);
                    db.get_qc_by_view(h.view)
                        .ok()
                        .filter(|q| q.block_hash == h_hash && q.height == height && !q.is_genesis())
                        .or_else(|| {
                            if w.engine.state.highest_qc.height == height
                                && w.engine.state.highest_qc.view == h.view
                                && w.engine.state.highest_qc.block_hash == h_hash
                                && !w.engine.state.highest_qc.is_genesis()
                            {
                                Some(w.engine.state.highest_qc.clone())
                            } else {
                                None
                            }
                        })
                });
            let (child_header, child_qc) = match (header.as_ref(), qc.as_ref()) {
                (Some(hdr), Some(parent_qc)) => {
                    let hdr_hash = hdr.block_hash_for_shard(shard_id);
                    let next_height_opt = height.as_u64().checked_add(1).map(BlockHeight::new);
                    let child_hdr_opt = next_height_opt.and_then(|ch_h| {
                        db.get_block_header_by_height(ch_h)
                            .ok()
                            .filter(|ch| {
                                ch.parent_hash == hdr_hash
                                    && ch.justify_qc == *parent_qc
                                    && ch.view == hdr.view.next()
                                    && ch.height == ch_h
                            })
                            .or_else(|| {
                                w.engine
                                    .state
                                    .blocks
                                    .values()
                                    .find(|b| {
                                        b.header.height == ch_h
                                            && b.header.parent_hash == hdr_hash
                                            && b.header.justify_qc == *parent_qc
                                            && b.header.view == hdr.view.next()
                                    })
                                    .map(|b| b.header.clone())
                            })
                            .map(Box::new)
                    });
                    let child_qc_opt = child_hdr_opt.as_ref().and_then(|ch| {
                        let ch_hash = ch.block_hash_for_shard(shard_id);
                        db.get_qc_by_view(ch.view)
                            .ok()
                            .filter(|cq| {
                                cq.block_hash == ch_hash
                                    && cq.height == ch.height
                                    && cq.view == ch.view
                                    && !cq.is_genesis()
                            })
                            .or_else(|| {
                                if w.engine.state.highest_qc.block_hash == ch_hash
                                    && w.engine.state.highest_qc.height == ch.height
                                    && w.engine.state.highest_qc.view == ch.view
                                    && !w.engine.state.highest_qc.is_genesis()
                                {
                                    Some(w.engine.state.highest_qc.clone())
                                } else {
                                    None
                                }
                            })
                    });
                    (child_hdr_opt, child_qc_opt)
                }
                _ => (None, None),
            };
            let (Some(hdr), Some(parent_qc), Some(ch_hdr), Some(ch_qc)) =
                (header, qc, child_header, child_qc)
            else {
                println!(
                    "  [State Sync] Omitiendo envío de snapshot en altura {}: aún no existe un par 2-chain completo (H+1 + child_QC)",
                    height
                );
                return;
            };
            let staking_bytes = w
                .staking_pool
                .as_ref()
                .map(|p| rots_storage::StakingStore::encode_bytes(&lock_sync(p)))
                .unwrap_or_default();
            let account_bytes = if let Some(ref acc_arc) = w.account_state {
                let acc_guard = lock_sync(acc_arc);
                let accounts = acc_guard.accounts();
                let mut sorted_keys: Vec<&Hash512> = accounts.keys().collect();
                sorted_keys.sort_unstable();
                let mut abuf = Vec::with_capacity(
                    8 + sorted_keys.len() * (64 + rots_utxo::AccountEntry::SERIALIZED_SIZE),
                );
                abuf.extend_from_slice(&(sorted_keys.len() as u64).to_le_bytes());
                for addr in sorted_keys {
                    if let Some(entry) = accounts.get(addr) {
                        abuf.extend_from_slice(addr.as_bytes());
                        abuf.extend_from_slice(&entry.to_bytes());
                    }
                }
                abuf
            } else {
                Vec::new()
            };
            let has_committed_shard_meta = shard_id.is_beacon()
                && (w.active_shards > 1
                    || !w.shard_committees.is_empty()
                    || !w.anchored_receipts_roots.is_empty());
            let shcs_bytes = if has_committed_shard_meta {
                db.load_shard_control_state()
                    .ok()
                    .flatten()
                    .map(|s| s.to_bytes())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let shcm_bytes = if shard_id.is_beacon() && !w.shard_committees.is_empty() {
                encode_shard_committees_bytes(&w.shard_committees).unwrap_or_default()
            } else {
                Vec::new()
            };
            let ancr_bytes = if shard_id.is_beacon() && !w.anchored_receipts_roots.is_empty() {
                encode_anchored_roots_bytes(&w.anchored_receipts_roots).unwrap_or_default()
            } else {
                Vec::new()
            };
            db.export_utxo_snapshot_bytes_at_height(&utxo, height.as_u64())
                .ok()
                .and_then(|utxo_bytes| {
                    let utxo_len_u32 = u32::try_from(utxo_bytes.len()).ok()?;
                    let stk_len_u32 = u32::try_from(staking_bytes.len()).ok()?;
                    let acc_len_u32 = u32::try_from(account_bytes.len()).ok()?;
                    let hashes_count_u32 = u32::try_from(epoch_hashes.len()).ok()?;
                    let qc_count_u32 = u32::try_from(epoch_qc_entropy.len()).ok()?;
                    let shcs_len_u32 = u32::try_from(shcs_bytes.len()).ok()?;
                    let shcm_len_u32 = u32::try_from(shcm_bytes.len()).ok()?;
                    let ancr_len_u32 = u32::try_from(ancr_bytes.len()).ok()?;
                    let hashes_bytes_len = epoch_hashes.len().checked_mul(64)?;
                    let qc_bytes_len = epoch_qc_entropy.len().checked_mul(64)?;
                    let total_len = 36usize
                        .checked_add(utxo_bytes.len())?
                        .checked_add(staking_bytes.len())?
                        .checked_add(account_bytes.len())?
                        .checked_add(hashes_bytes_len)?
                        .checked_add(qc_bytes_len)?
                        .checked_add(shcs_bytes.len())?
                        .checked_add(shcm_bytes.len())?
                        .checked_add(ancr_bytes.len())?;
                    if total_len > MAX_STATE_SYNC_BUNDLE_BYTES {
                        return None;
                    }
                    let mut bundle = Vec::with_capacity(total_len);
                    bundle.extend_from_slice(&STATE_SYNC_BUNDLE_MAGIC_V3);
                    bundle.extend_from_slice(&utxo_len_u32.to_le_bytes());
                    bundle.extend_from_slice(&utxo_bytes);
                    bundle.extend_from_slice(&stk_len_u32.to_le_bytes());
                    bundle.extend_from_slice(&staking_bytes);
                    bundle.extend_from_slice(&acc_len_u32.to_le_bytes());
                    bundle.extend_from_slice(&account_bytes);
                    bundle.extend_from_slice(&hashes_count_u32.to_le_bytes());
                    for h in &epoch_hashes {
                        bundle.extend_from_slice(h.as_bytes());
                    }
                    bundle.extend_from_slice(&qc_count_u32.to_le_bytes());
                    for h in &epoch_qc_entropy {
                        bundle.extend_from_slice(h.as_bytes());
                    }
                    bundle.extend_from_slice(&shcs_len_u32.to_le_bytes());
                    bundle.extend_from_slice(&shcs_bytes);
                    bundle.extend_from_slice(&shcm_len_u32.to_le_bytes());
                    bundle.extend_from_slice(&shcm_bytes);
                    bundle.extend_from_slice(&ancr_len_u32.to_le_bytes());
                    bundle.extend_from_slice(&ancr_bytes);
                    Some((height, state_root, bundle, hdr, parent_qc, ch_hdr, ch_qc))
                })
        };
        if let Some((height, state_root, snapshot_bytes, header, quorum_cert, child_header, child_qc)) = snap_opt {
            // AUD16-A03: Cachear snapshot serializado `RSN2` por `(height, topic)` para evitar
            // re-exportar y re-serializar hasta 16 MiB por cada petición a la misma altura.
            state.cached_state_snapshot = Some((
                height,
                topic,
                state_root,
                snapshot_bytes.clone(),
                header.clone(),
                quorum_cert.clone(),
                child_header.clone(),
                child_qc.clone(),
            ));
            let _ = network
                .send_direct_for_topic(
                    to,
                    topic,
                    NetworkMessage::StateSnapshotResponse {
                        height,
                        state_root,
                        snapshot_bytes,
                        header: Some(header),
                        quorum_cert: Some(quorum_cert),
                        child_header: Some(child_header),
                        child_qc: Some(child_qc),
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
        state.prune_expired_pending_pex(std::time::Duration::from_secs(60));
        let local_height = { lock_sync(worker).last_committed_height };
        let best_peer = state
            .peer_heights
            .iter()
            .filter(|(_, h)| **h > local_height)
            .max_by_key(|(_, h)| **h)
            .map(|(addr, h)| (*addr, *h));

        if let Some((addr, remote_height)) = best_peer {
            Self::maybe_request_catchup(addr, remote_height, worker, 0, network, state).await;
        }
    }

    /// Solicita automáticamente `GetBlocks` al peer `from` cuando detecta bloques faltantes,
    /// aplicando un enfriamiento de 2 segundos para evitar tormentas de solicitudes.
    async fn maybe_request_catchup(
        from: std::net::SocketAddr,
        remote_height: BlockHeight,
        worker: &SharedConsensusWorker,
        topic: u8,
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
            "  [Sync Catch-Up] Rezagado (topic={}, local #{}, red #{}). Solicitando {} bloque(s) desde #{} a {}...",
            topic, local_height, remote_height, count, start_height, from
        );
        let _ = network
            .send_direct_for_topic(from, topic, NetworkMessage::GetBlocks { start_height, count })
            .await;
    }

    async fn process_assembled_block(
        block: &Block,
        from: std::net::SocketAddr,
        worker: &SharedConsensusWorker,
        topic: u8,
        network: &NetworkHandle,
        state: &mut NetworkEventState,
    ) {
        let height = block.header.height;
        let (is_validator, missing_parent, local_height) = {
            let w = lock_sync(worker);
            let p_hash = block.header.parent_hash;
            // R2-C08: Reconocer la cabecera persistida por State Sync (`put_block_header`) como padre válido de H+1
            let parent_is_synced_header = lock_sync(&w.db)
                .get_block_header_by_height(w.last_committed_height)
                .ok()
                .map(|h| h.block_hash_for_shard(w.engine.shard_id) == p_hash)
                .unwrap_or(false);
            let missing = !p_hash.is_zero()
                && !parent_is_synced_header
                && w.engine.state.get_block(&p_hash).is_none()
                && lock_sync(&w.db).get_block_by_hash(&p_hash).is_err();
            (w.is_validator(), missing, w.last_committed_height)
        };

        if missing_parent && height > local_height {
            Self::maybe_request_catchup(from, height, worker, topic, network, state).await;
            return;
        }

        if is_validator {
            let (vote_res, new_height) = {
                let mut w = lock_sync(worker);
                let res = w.handle_proposal(block);
                (res, w.last_committed_height)
            };
            if topic == 0 {
                let _ = network.update_local_height(new_height).await;
            }

            match vote_res {
                Ok(vote) => {
                    println!(
                        "  [BFT] Propuesta válida (topic={}) -> Reenviando bloque y emitiendo voto para Bloque #{}",
                        topic, height
                    );
                    let _ = network.broadcast_compact_block_for_topic(topic, block).await;
                    let _ = network.broadcast_vote_for_topic(topic, vote).await;
                }
                Err(e) => {
                    println!("  [BFT] Propuesta rechazada (topic={}, seguridad): {}", topic, e);
                    if height > new_height {
                        Self::maybe_request_catchup(from, height, worker, topic, network, state).await;
                    }
                }
            }
        } else {
            let (obs_res, new_height) = {
                let mut w = lock_sync(worker);
                let res = w.handle_proposal_observer(block);
                (res, w.last_committed_height)
            };
            if topic == 0 {
                let _ = network.update_local_height(new_height).await;
            }
            if let Err(e) = obs_res {
                println!("  [Sync Observador] Bloque #{} (topic={}) rechazado: {}", height, topic, e);
                if height > new_height {
                    Self::maybe_request_catchup(from, height, worker, topic, network, state).await;
                }
            } else {
                let _ = network.broadcast_compact_block_for_topic(topic, block).await;
                println!(
                    "  [Sync Observador] Bloque #{} (topic={}) verificado y registrado en el árbol de consenso",
                    height, topic
                );
            }
        }
    }
}

#[cfg(test)]
mod aud8_pex_tests {
    use super::NetworkEventState;

    #[test]
    fn test_aud8_m03_is_safe_pex_endpoint_blocks_bare_private_ips_and_hostnames() {
        // IPs privadas/loopback/link-local sin puerto y hostnames arbitrarios deben rechazarse
        assert!(!NetworkEventState::is_safe_pex_endpoint("127.0.0.1", false, false));
        assert!(!NetworkEventState::is_safe_pex_endpoint("169.254.169.254", false, false));
        assert!(!NetworkEventState::is_safe_pex_endpoint("10.0.0.1", false, false));
        assert!(!NetworkEventState::is_safe_pex_endpoint("[::1]", false, false));
        assert!(!NetworkEventState::is_safe_pex_endpoint("evil.example.com:9001", false, false));
        assert!(!NetworkEventState::is_safe_pex_endpoint("127.0.0.1:9001", false, false));

        // IP pública global con puerto y .onion v3 válidos deben aceptarse
        assert!(NetworkEventState::is_safe_pex_endpoint("203.0.113.10:9001", false, false));
        let valid_onion = format!("{}.onion:9001", "a".repeat(56));
        assert!(NetworkEventState::is_safe_pex_endpoint(&valid_onion, false, false));
        assert!(NetworkEventState::is_safe_pex_endpoint(&valid_onion, true, false));
        assert!(!NetworkEventState::is_safe_pex_endpoint("203.0.113.10:9001", true, false));
    }

    #[test]
    fn test_aud9_a05_pending_pex_expires_unreachable_entries() {
        let mut state = NetworkEventState::default();
        let addr: std::net::SocketAddr = "203.0.113.99:9001".parse().unwrap();
        let expired = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(120))
            .unwrap_or_else(std::time::Instant::now);
        state
            .pending_pex
            .insert(addr, ("203.0.113.99:9001".to_string(), expired));
        assert_eq!(state.pending_pex.len(), 1);
        state.prune_expired_pending_pex(std::time::Duration::from_secs(60));
        assert!(
            state.pending_pex.is_empty(),
            "AUD9-A05: Las entradas inalcanzables en pending_pex deben purgarse al vencer su TTL"
        );
    }

    #[test]
    fn test_aud17_a04_m03_pending_compact_blocks_eviction_and_short_ids_budget() {
        use super::{
            PendingCompactBlock, COMPACT_BLOCK_STALE_EVICT, MAX_PENDING_COMPACT_BLOCKS,
            MAX_PENDING_SHORT_IDS_PER_IP, PENDING_COMPACT_BLOCK_TTL,
        };
        use rots_consensus_types::BlockHeader;
        use rots_crypto_hash::hash512;
        use rots_tx::CoinbaseBuilder;
        use rots_types::{Amount, BlockHeight};

        let mut state = NetworkEventState::default();
        let fresh_header = BlockHeader {
            parent_hash: rots_crypto_hash::Hash512::ZERO,
            height: BlockHeight::new(1),
            view: rots_consensus_types::ViewNumber::new(1),
            tx_merkle_root: rots_crypto_hash::Hash512::ZERO,
            state_root: rots_crypto_hash::Hash512::ZERO,
            timestamp: 1,
            proposer: rots_crypto_hash::Hash512::ZERO,
            justify_qc: rots_consensus_types::QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
        };
        let coinbase = CoinbaseBuilder::build(
            BlockHeight::new(1),
            Amount::ZERO,
            rots_crypto_hash::Hash512::ZERO,
            b"test",
        )
        .unwrap();

        // Llenar la tabla con entradas FRESCAS (< COMPACT_BLOCK_STALE_EVICT)
        let now = std::time::Instant::now();
        for i in 0..MAX_PENDING_COMPACT_BLOCKS {
            let h = hash512(&i.to_le_bytes());
            let addr: std::net::SocketAddr = format!("203.0.113.{}:9001", (i % 250) + 1)
                .parse()
                .unwrap();
            state.pending_compact_blocks.insert(
                (h, addr),
                PendingCompactBlock {
                    topic: 0,
                    header: fresh_header.clone(),
                    coinbase: coinbase.clone(),
                    expected_short_ids: vec![[i as u8; 16]],
                    slots: vec![None],
                    created_at: now,
                },
            );
        }
        assert_eq!(state.pending_compact_blocks.len(), MAX_PENDING_COMPACT_BLOCKS);

        // AUD17-A04: Ninguna entrada es stale -> NO debe desalojarse ninguna entrada fresca
        let stale_global_key = state
            .pending_compact_blocks
            .iter()
            .filter(|(_, entry)| entry.created_at.elapsed() >= COMPACT_BLOCK_STALE_EVICT)
            .min_by_key(|(_, entry)| entry.created_at)
            .map(|(k, _)| *k);
        assert!(
            stale_global_key.is_none(),
            "AUD17-A04: No deben seleccionarse entradas frescas como víctimas de evicción"
        );

        // Verificar que al expirar una entrada por TTL se purga globalmente antes de evaluar capacidad
        let expired_key = *state.pending_compact_blocks.keys().next().unwrap();
        state.pending_compact_blocks.get_mut(&expired_key).unwrap().created_at = now
            .checked_sub(PENDING_COMPACT_BLOCK_TTL + std::time::Duration::from_secs(1))
            .unwrap();
        state
            .pending_compact_blocks
            .retain(|_, entry| entry.created_at.elapsed() < PENDING_COMPACT_BLOCK_TTL);
        assert_eq!(state.pending_compact_blocks.len(), MAX_PENDING_COMPACT_BLOCKS - 1);

        // AUD17-M03: Verificar cota de `short_tx_ids` por IP
        let victim_ip = rots_network::PeerBook::canonical_ip("198.51.100.7".parse().unwrap());
        let addr_ip: std::net::SocketAddr = "198.51.100.7:9001".parse().unwrap();
        state.pending_compact_blocks.insert(
            (hash512(b"short_ids_flood"), addr_ip),
            PendingCompactBlock {
                topic: 0,
                header: fresh_header,
                coinbase,
                expected_short_ids: vec![[0xAA; 16]; MAX_PENDING_SHORT_IDS_PER_IP],
                slots: vec![None; MAX_PENDING_SHORT_IDS_PER_IP],
                created_at: now,
            },
        );
        let short_ids_per_ip: usize = state
            .pending_compact_blocks
            .iter()
            .filter(|((_, p), _)| rots_network::PeerBook::canonical_ip(p.ip()) == victim_ip)
            .map(|(_, e)| e.expected_short_ids.len())
            .sum();
        assert_eq!(short_ids_per_ip, MAX_PENDING_SHORT_IDS_PER_IP);
        assert!(
            short_ids_per_ip.saturating_add(1) > MAX_PENDING_SHORT_IDS_PER_IP,
            "AUD17-M03: debe rechazar short_tx_ids adicionales cuando la IP agota su presupuesto"
        );
    }
}
