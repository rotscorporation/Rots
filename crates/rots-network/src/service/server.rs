//! Servidor central del nodo P2P que orquesta conexiones entrantes, salientes y enrutamiento de gossip.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};

use rots_crypto_hash::Hash512;
use rots_types::BlockHeight;

use super::events::{NetworkCommand, NetworkEvent};
use super::handle::NetworkHandle;
use crate::codec::frame::NetworkFrame;
use crate::error::NetworkError;
use crate::gossip::GossipEngine;
use crate::message::types::{MessagePriority, NetworkMessage};
use crate::peer::PeerBook;
use crate::transport::{
    FramedConnection, I2pSamSession, PeerConnector, TransportMode, DEFAULT_I2P_SAM_ADDR,
};

/// Capacidad de la cola crítica (votos, QCs, timeouts, ping/pong, handshake, IHAVE/IWANT).
const CRITICAL_QUEUE_CAPACITY: usize = 256;
/// Capacidad de la cola normal (bloques compactos, peticiones de TXs, crLists, PEX).
const NORMAL_QUEUE_CAPACITY: usize = 256;
/// Capacidad de la cola bulk (transacciones completas, sync de bloques y snapshots).
const BULK_QUEUE_CAPACITY: usize = 64;
/// Presupuesto máximo de bytes en cola por peer para tráfico `Normal` + `Bulk` (24 MiB, AUD16-A03).
pub const MAX_PEER_QUEUED_BYTES: usize = 24 * 1024 * 1024;

/// Wrapper RAII que descuenta automáticamente el tamaño de un mensaje en cola al enviarse o descartarse (AUD16-A03).
#[derive(Debug)]
pub struct QueuedFrame {
    msg: NetworkMessage,
    bytes: usize,
    queued_bytes: Option<Arc<AtomicUsize>>,
}

impl QueuedFrame {
    pub fn untracked(msg: NetworkMessage) -> Self {
        Self {
            msg,
            bytes: 0,
            queued_bytes: None,
        }
    }

    pub fn tracked(msg: NetworkMessage, bytes: usize, counter: Arc<AtomicUsize>) -> Self {
        Self {
            msg,
            bytes,
            queued_bytes: Some(counter),
        }
    }

    pub fn message(&self) -> &NetworkMessage {
        &self.msg
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for QueuedFrame {
    fn drop(&mut self) {
        if let Some(ref counter) = self.queued_bytes {
            counter.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

/// Resultado del envío no bloqueante a los canales prioritarios de un peer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PeerSendOutcome {
    Sent,
    DroppedCongested,
    Closed,
}

/// Canales de salida priorizados por peer para evitar Head-of-Line blocking y desconexiones en cascada sobre Tor.
#[derive(Clone, Debug)]
pub struct PeerTxChannels {
    pub critical: mpsc::Sender<QueuedFrame>,
    pub normal: mpsc::Sender<QueuedFrame>,
    pub bulk: mpsc::Sender<QueuedFrame>,
    pub queued_bytes: Arc<AtomicUsize>,
}

/// Referencia débil a los canales de un peer (permite respuestas locales sin mantener vivo el canal tras cierre).
#[derive(Clone, Debug)]
pub struct WeakPeerTxChannels {
    pub critical: mpsc::WeakSender<QueuedFrame>,
    pub normal: mpsc::WeakSender<QueuedFrame>,
    pub bulk: mpsc::WeakSender<QueuedFrame>,
    pub queued_bytes: Arc<AtomicUsize>,
}

impl PeerTxChannels {
    pub fn downgrade(&self) -> WeakPeerTxChannels {
        WeakPeerTxChannels {
            critical: self.critical.downgrade(),
            normal: self.normal.downgrade(),
            bulk: self.bulk.downgrade(),
            queued_bytes: Arc::clone(&self.queued_bytes),
        }
    }

    pub fn same_session(&self, weak: &WeakPeerTxChannels) -> bool {
        weak.critical
            .upgrade()
            .map(|w| self.critical.same_channel(&w))
            .unwrap_or(false)
    }

    /// Enruta el mensaje al canal correspondiente según `msg.priority()`.
    /// Nunca bloquea: `Normal` y `Bulk` comparten el presupuesto `MAX_PEER_QUEUED_BYTES` (24 MiB),
    /// garantizando que `Critical` nunca sea bloqueado por tráfico bulk (AUD16-A03).
    pub fn try_send_prioritized(&self, msg: NetworkMessage) -> PeerSendOutcome {
        match msg.priority() {
            MessagePriority::Critical => match self.critical.try_send(QueuedFrame::untracked(msg)) {
                Ok(()) => PeerSendOutcome::Sent,
                Err(mpsc::error::TrySendError::Full(_)) => PeerSendOutcome::DroppedCongested,
                Err(mpsc::error::TrySendError::Closed(_)) => PeerSendOutcome::Closed,
            },
            prio @ (MessagePriority::Normal | MessagePriority::Bulk) => {
                let bytes = crate::message::codec::MessageCodec::encode(&msg).len().max(1);
                if self
                    .queued_bytes
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        let next = cur.checked_add(bytes)?;
                        if next <= MAX_PEER_QUEUED_BYTES {
                            Some(next)
                        } else {
                            None
                        }
                    })
                    .is_err()
                {
                    return PeerSendOutcome::DroppedCongested;
                }
                let frame = QueuedFrame::tracked(msg, bytes, Arc::clone(&self.queued_bytes));
                let sender = match prio {
                    MessagePriority::Normal => &self.normal,
                    MessagePriority::Bulk => &self.bulk,
                    MessagePriority::Critical => unreachable!(),
                };
                match sender.try_send(frame) {
                    Ok(()) => PeerSendOutcome::Sent,
                    Err(mpsc::error::TrySendError::Full(_)) => PeerSendOutcome::DroppedCongested,
                    Err(mpsc::error::TrySendError::Closed(_)) => PeerSendOutcome::Closed,
                }
            }
        }
    }
}

impl WeakPeerTxChannels {
    pub fn upgrade(&self) -> Option<PeerTxChannels> {
        Some(PeerTxChannels {
            critical: self.critical.upgrade()?,
            normal: self.normal.upgrade()?,
            bulk: self.bulk.upgrade()?,
            queued_bytes: Arc::clone(&self.queued_bytes),
        })
    }
}

/// Versión del protocolo de red ROTS.
pub const NETWORK_PROTOCOL_VERSION: u32 = 1;

/// Límite por defecto de peers concurrentes conectados a nivel P2P.
pub const DEFAULT_MAX_PEERS: usize = 50;

/// Máximo de conexiones entrantes simultáneas permitidas desde una misma IP externa (anti-Sybil/Eclipse).
pub const MAX_INBOUND_PER_IP: usize = 4;

fn lock_unpoison<T>(m: &std::sync::Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Canonicaliza un endpoint para deduplicar `dialing_in_flight` (`SocketAddr` con IP canónica o minúsculas).
fn canonical_dial_key(endpoint: &str) -> String {
    let trimmed = endpoint.trim();
    if let Ok(a) = trimmed.parse::<SocketAddr>() {
        SocketAddr::new(PeerBook::canonical_ip(a.ip()), a.port()).to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Configuración para inicializar el servidor de red.
#[derive(Clone, Debug)]
pub struct NetworkConfig {
    /// Dirección de escucha TCP (ej. 127.0.0.1:9000 o 0.0.0.0:9000).
    pub listen_addr: SocketAddr,
    /// Hash del bloque Génesis de la red para garantizar compatibilidad de cadena.
    pub genesis_hash: Hash512,
    /// Altura inicial de bloque reportada por el nodo.
    pub initial_height: BlockHeight,
    /// Intervalo en segundos para enviar pings de latido a los peers.
    pub ping_interval_secs: u64,
    /// Límite máximo de conexiones peer simultáneas activas.
    pub max_peers: usize,
    /// Modo estricto Tor-only: escucha únicamente en loopback y rechaza endpoints salientes no-.onion.
    pub tor_only: bool,
    /// Modo estricto I2P-only: escucha solo en loopback/SAMv3 y rechaza endpoints salientes no-.b32.i2p.
    pub i2p_only: bool,
    /// Habilita el transporte anónimo I2Pd vía SAMv3 (compatible con modo híbrido o `i2p_only`).
    pub i2p_enabled: bool,
    /// Dirección del puente SAMv3 de `i2pd` (por defecto `127.0.0.1:7656`).
    pub i2p_sam_addr: Option<String>,
    /// Identificador de sesión SAMv3 local (por defecto `"rots_p2p_<port>"`).
    pub i2p_session_id: Option<String>,
    /// Ruta opcional del archivo de identidad persistente `.b32.i2p`.
    pub i2p_key_path: Option<std::path::PathBuf>,
    /// Si es `true`, exige completar `HandshakeChallengeResponse` PQC vinculada al transcript ML-KEM antes de aceptar gossip.
    pub require_peer_auth: bool,
    /// Lista opcional de `validator_id` permitidos del comité BFT (si está no vacía, solo miembros del comité autentican sesión P2P).
    pub allowed_committee_ids: Vec<Hash512>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:8333".parse().unwrap(),
            genesis_hash: Hash512::ZERO,
            initial_height: BlockHeight::GENESIS,
            ping_interval_secs: 15,
            max_peers: DEFAULT_MAX_PEERS,
            tor_only: false,
            i2p_only: false,
            i2p_enabled: false,
            i2p_sam_addr: None,
            i2p_session_id: None,
            i2p_key_path: None,
            require_peer_auth: false,
            allowed_committee_ids: Vec::new(),
        }
    }
}

impl NetworkConfig {
    /// Deriva el `TransportMode` efectivo a partir de las banderas `tor_only`, `i2p_only` e `i2p_enabled`.
    pub fn transport_mode(&self) -> TransportMode {
        if self.i2p_only {
            TransportMode::I2pOnly
        } else if self.tor_only {
            TransportMode::TorOnly
        } else if self.i2p_enabled {
            TransportMode::Hybrid
        } else {
            TransportMode::Direct
        }
    }
}

/// # Orden de Adquisición de Mutex (NET-03: Prevención estricta de deadlocks)
///
/// 1. `peer_book` (`std::sync::Mutex`) — primero y de corta duración.
/// 2. `gossip_engine` (`std::sync::Mutex`) — segundo.
/// 3. `peer_senders` (`tokio::sync::Mutex`) — tercero y último.
pub struct NetworkServer {
    config: NetworkConfig,
    best_height: Arc<AtomicU64>,
    peer_book: Arc<std::sync::Mutex<PeerBook>>,
    gossip_engine: Arc<std::sync::Mutex<GossipEngine>>,
    peer_senders: Arc<Mutex<HashMap<SocketAddr, PeerTxChannels>>>,
    event_tx: mpsc::Sender<NetworkEvent>,
    command_rx: mpsc::Receiver<NetworkCommand>,
}

impl NetworkServer {
    /// Inicializa un nuevo servidor de red con su correspondiente canal de eventos y comandos.
    pub fn new(
        config: NetworkConfig,
        event_buffer_size: usize,
    ) -> (Self, NetworkHandle, mpsc::Receiver<NetworkEvent>) {
        let (command_tx, command_rx) = mpsc::channel(event_buffer_size);
        let (event_tx, event_rx) = mpsc::channel(event_buffer_size);

        let best_height = Arc::new(AtomicU64::new(config.initial_height.as_u64()));
        let peer_book = Arc::new(std::sync::Mutex::new(PeerBook::new()));
        let gossip_engine = Arc::new(std::sync::Mutex::new(GossipEngine::new()));
        let peer_senders = Arc::new(Mutex::new(HashMap::new()));

        let server = Self {
            config,
            best_height,
            peer_book,
            gossip_engine,
            peer_senders,
            event_tx,
            command_rx,
        };

        let handle = NetworkHandle::new(command_tx);
        (server, handle, event_rx)
    }

    /// Actualiza la altura máxima conocida de la cadena local.
    pub fn update_local_height(&self, height: BlockHeight) {
        self.best_height.store(height.as_u64(), Ordering::Release);
    }

    /// Obtiene una copia del libro de peers en memoria.
    pub fn peer_book(&self) -> PeerBook {
        lock_unpoison(&self.peer_book).clone()
    }

    /// Ejecuta el bucle principal del servidor de red como tarea asíncrona.
    pub async fn run(mut self) -> Result<(), NetworkError> {
        let bind_addr = if (self.config.tor_only || self.config.i2p_only)
            && !self.config.listen_addr.ip().is_loopback()
        {
            SocketAddr::from(([127, 0, 0, 1], self.config.listen_addr.port()))
        } else {
            self.config.listen_addr
        };
        let listener = TcpListener::bind(bind_addr).await?;
        let actual_addr = listener.local_addr()?;

        // Tarea en segundo plano para escuchar conexiones entrantes
        let peer_book_listener = Arc::clone(&self.peer_book);
        let gossip_listener = Arc::clone(&self.gossip_engine);
        let peer_senders_listener = Arc::clone(&self.peer_senders);
        let event_tx_listener = self.event_tx.clone();
        let best_height_listener = Arc::clone(&self.best_height);
        let genesis_hash = self.config.genesis_hash;
        let listen_port = actual_addr.port();
        let max_peers = self.config.max_peers;
        let ping_interval_secs = self.config.ping_interval_secs;
        let require_peer_auth = self.config.require_peer_auth;
        let tor_only_listener = self.config.tor_only;
        let allowed_committee_arc: Arc<Vec<Hash512>> =
            Arc::new(self.config.allowed_committee_ids.clone());

        // Supervisor/listener autónomo de I2Pd SAMv3 (conexiones entrantes anónimas sin abrir puertos en el router)
        if self.config.i2p_enabled || self.config.i2p_only {
            let sam_addr = self
                .config
                .i2p_sam_addr
                .clone()
                .unwrap_or_else(|| DEFAULT_I2P_SAM_ADDR.to_string());
            let session_id = self
                .config
                .i2p_session_id
                .clone()
                .unwrap_or_else(|| format!("rots_p2p_{}", actual_addr.port()));
            let key_path = self.config.i2p_key_path.clone();
            let p_book = Arc::clone(&self.peer_book);
            let g_engine = Arc::clone(&self.gossip_engine);
            let p_senders = Arc::clone(&self.peer_senders);
            let ev_tx = self.event_tx.clone();
            let height_arc = Arc::clone(&self.best_height);
            let gen_hash = self.config.genesis_hash;
            let l_port = actual_addr.port();
            let max_peers_i2p = self.config.max_peers;
            let ping_secs = self.config.ping_interval_secs;
            let require_auth = self.config.require_peer_auth;
            let allowed_comm = Arc::clone(&allowed_committee_arc);

            tokio::spawn(async move {
                loop {
                    match I2pSamSession::connect_and_create(
                        &sam_addr,
                        &session_id,
                        key_path.as_deref(),
                    )
                    .await
                    {
                        Ok(session) => {
                            let ep = format!("{}:{}", session.info().b32_address, l_port);
                            println!("  ★ I2Pd SAMv3 activo: {}", ep);
                            lock_unpoison(&p_book).add_known_endpoint(ep);

                            let max_inbound_i2p = ((max_peers_i2p * 3) / 4).max(1);
                            let i2p_semaphore = Arc::new(tokio::sync::Semaphore::new(max_inbound_i2p));
                            let mut i2p_ephemeral_port: u16 = 40_000;
                            loop {
                                match session.accept_stream().await {
                                    Ok((stream, remote_b32)) => {
                                        // MED-04: Asignar puerto virtual efímero único por conexión I2P entrante
                                        // preservando la IP virtual derivada de `remote_b32` para cupos/baneo por IP.
                                        let eph_port = i2p_ephemeral_port;
                                        i2p_ephemeral_port = if i2p_ephemeral_port >= 65_000 {
                                            40_000
                                        } else {
                                            i2p_ephemeral_port + 1
                                        };
                                        let virtual_addr =
                                            PeerConnector::derive_i2p_virtual_addr(&remote_b32, eph_port);
                                        let current_peers = p_senders.lock().await.len();
                                        if current_peers >= max_peers_i2p {
                                            continue;
                                        }
                                        let reserved = lock_unpoison(&p_book).try_reserve_inbound(
                                            virtual_addr,
                                            MAX_INBOUND_PER_IP,
                                            max_inbound_i2p,
                                            true,
                                        );
                                        if !reserved {
                                            continue;
                                        }
                                        let Ok(permit) = i2p_semaphore.clone().try_acquire_owned() else {
                                            lock_unpoison(&p_book).release_connecting(&virtual_addr);
                                            continue;
                                        };
                                        let conn = FramedConnection::new(stream, virtual_addr);
                                        let pb = Arc::clone(&p_book);
                                        let ge = Arc::clone(&g_engine);
                                        let ps = Arc::clone(&p_senders);
                                        let etx = ev_tx.clone();
                                        let ha = Arc::clone(&height_arc);
                                        let ac = Arc::clone(&allowed_comm);
                                        tokio::spawn(async move {
                                            let _permit = permit;
                                            let pb_guard = Arc::clone(&pb);
                                            let res = Self::handle_inbound_connection(
                                                conn,
                                                virtual_addr,
                                                gen_hash,
                                                l_port,
                                                ha,
                                                pb,
                                                ge,
                                                ps,
                                                etx,
                                                max_peers_i2p,
                                                ping_secs,
                                                require_auth,
                                                ac,
                                            )
                                            .await;
                                            if res.is_err() {
                                                lock_unpoison(&pb_guard).release_connecting(&virtual_addr);
                                            }
                                        });
                                    }
                                    Err(e) => {
                                        eprintln!(
                                            "  • [Supervisor I2Pd] Sesión SAMv3 interrumpida ({}); reintentando en 30s...",
                                            e
                                        );
                                        break;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!(
                                "  • [Supervisor I2Pd] SAMv3 no disponible en {} ({}); reintentando en 30s...",
                                sam_addr, e
                            );
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                }
            });
        }
        let allowed_committee_listener = Arc::clone(&allowed_committee_arc);
        // Reservar al menos 25% de slots para conexiones salientes (anti-Eclipse cuando max_peers >= 4)
        let max_inbound_slots = if max_peers >= 4 {
            max_peers.saturating_sub(max_peers / 4)
        } else {
            max_peers
        };
        let connection_semaphore = Arc::new(tokio::sync::Semaphore::new(max_peers.saturating_mul(2).max(2)));

        tokio::spawn(async move {
            loop {
                let (stream, remote_addr) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("  [P2P] Error transitorio en listener.accept(): {}", e);
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let enforce_ip_limit =
                    !PeerBook::canonical_ip(remote_addr.ip()).is_loopback() || tor_only_listener;
                let max_per_ip = if tor_only_listener {
                    max_inbound_slots
                } else {
                    MAX_INBOUND_PER_IP
                };
                let reserved = lock_unpoison(&peer_book_listener).try_reserve_inbound(
                    remote_addr,
                    max_per_ip,
                    max_inbound_slots,
                    enforce_ip_limit,
                );
                if !reserved {
                    continue;
                }

                let permit = match connection_semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        lock_unpoison(&peer_book_listener).release_connecting(&remote_addr);
                        continue;
                    }
                };

                let current_peers = peer_senders_listener.lock().await.len();
                if current_peers >= max_peers {
                    lock_unpoison(&peer_book_listener).release_connecting(&remote_addr);
                    continue;
                }

                let conn = FramedConnection::new(stream, remote_addr);
                let p_book = Arc::clone(&peer_book_listener);
                let g_engine = Arc::clone(&gossip_listener);
                let p_senders = Arc::clone(&peer_senders_listener);
                let ev_tx = event_tx_listener.clone();
                let height_arc = Arc::clone(&best_height_listener);
                let allowed_comm = Arc::clone(&allowed_committee_listener);

                tokio::spawn(async move {
                    let _permit = permit;
                    let pb_guard = Arc::clone(&p_book);
                    let res = Self::handle_inbound_connection(
                        conn,
                        remote_addr,
                        genesis_hash,
                        listen_port,
                        height_arc,
                        p_book,
                        g_engine,
                        p_senders,
                        ev_tx,
                        max_peers,
                        ping_interval_secs,
                        require_peer_auth,
                        allowed_comm,
                    )
                    .await;
                    if res.is_err() {
                        lock_unpoison(&pb_guard).release_connecting(&remote_addr);
                    }
                });
            }
        });

        // AUD-A05: Semáforo de marcaciones salientes y conjunto en vuelo para impedir tormentas
        // de sockets TCP / circuitos Tor SOCKS5 y evitar marcar repetidamente el mismo endpoint.
        let outbound_dial_semaphore = Arc::new(tokio::sync::Semaphore::new(16));
        let dialing_in_flight: Arc<std::sync::Mutex<std::collections::HashSet<String>>> =
            Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));

        // Bucle de despacho de comandos recibidos del nodo
        while let Some(command) = self.command_rx.recv().await {
            match command {
                NetworkCommand::BroadcastTx(tx) => {
                    let msg = NetworkMessage::GossipTx { tx };
                    lock_unpoison(&self.gossip_engine).register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastBlock(block) => {
                    let msg = NetworkMessage::GossipBlock { block };
                    lock_unpoison(&self.gossip_engine).register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastCompactBlock {
                    header,
                    coinbase,
                    short_tx_ids,
                } => {
                    let msg = NetworkMessage::GossipCompactBlock {
                        header,
                        coinbase,
                        short_tx_ids,
                    };
                    lock_unpoison(&self.gossip_engine).register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::RegisterKnownEndpoint(endpoint) => {
                    let trimmed = endpoint.trim();
                    if !PeerConnector::is_valid_pex_endpoint(trimmed) {
                        continue;
                    }
                    let allowed = if self.config.tor_only {
                        PeerConnector::parse_endpoint(trimmed)
                            .map(|(_, _, is_onion)| is_onion)
                            .unwrap_or(false)
                    } else if self.config.i2p_only {
                        PeerConnector::parse_endpoint(trimmed)
                            .map(|(host, _, is_onion)| {
                                !is_onion && PeerConnector::is_valid_i2p_b32_host(&host)
                            })
                            .unwrap_or(false)
                    } else {
                        true
                    };
                    if allowed {
                        lock_unpoison(&self.peer_book).add_known_endpoint(trimmed.to_string());
                    }
                }
                NetworkCommand::BroadcastVote(vote) => {
                    let msg = NetworkMessage::GossipVote { vote };
                    lock_unpoison(&self.gossip_engine).register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastQc(qc) => {
                    let msg = NetworkMessage::GossipQc { qc };
                    lock_unpoison(&self.gossip_engine).register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastCrList(cr_list) => {
                    let msg = NetworkMessage::GossipCrList { cr_list };
                    lock_unpoison(&self.gossip_engine).register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastSignedCrList(signed_cr_list) => {
                    let msg = NetworkMessage::GossipSignedCrList { signed_cr_list };
                    lock_unpoison(&self.gossip_engine).register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastEncryptedTx(entry) => {
                    let msg = NetworkMessage::GossipEncryptedTx { entry };
                    lock_unpoison(&self.gossip_engine).register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastDecryptionShare { blind_id, share } => {
                    let msg = NetworkMessage::GossipDecryptionShare { blind_id, share };
                    lock_unpoison(&self.gossip_engine).register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastTimeoutVote(timeout_vote) => {
                    let msg = NetworkMessage::GossipTimeoutVote { timeout_vote };
                    lock_unpoison(&self.gossip_engine).register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastTimeoutCert(timeout_cert) => {
                    let msg = NetworkMessage::GossipTimeoutCert { timeout_cert };
                    lock_unpoison(&self.gossip_engine).register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::SendDirect { to, message } => {
                    if let NetworkMessage::HandshakeChallenge { ref nonce } = message {
                        lock_unpoison(&self.peer_book).set_challenge_nonce(&to, nonce.clone());
                    }
                    let sender_opt = {
                        let senders = self.peer_senders.lock().await;
                        senders.get(&to).cloned()
                    };
                    if let Some(sender) = sender_opt {
                        // AUD5-A01: No remover `peer_senders` fuera de `run_peer_session` para impedir
                        // carreras de sobrescritura o fugas de `PeerStatus::Active` sin `mark_disconnected`.
                        let _ = sender.try_send_prioritized(message);
                    }
                }
                NetworkCommand::ConnectPeer { addr } => {
                    // Respetar estrictamente `tor_only`/`i2p_only` también en ConnectPeer (anti-fuga de IP)
                    if (self.config.tor_only || self.config.i2p_only) && !addr.ip().is_loopback() {
                        continue;
                    }
                    let Ok(dial_permit) = outbound_dial_semaphore.clone().try_acquire_owned() else {
                        continue;
                    };
                    let canonical_addr =
                        SocketAddr::new(PeerBook::canonical_ip(addr.ip()), addr.port());
                    let addr_key = canonical_addr.to_string();
                    {
                        let mut inflight = lock_unpoison(&dialing_in_flight);
                        if !inflight.insert(addr_key.clone()) {
                            drop(dial_permit);
                            continue;
                        }
                    }
                    let p_book = Arc::clone(&self.peer_book);
                    let g_engine = Arc::clone(&self.gossip_engine);
                    let p_senders = Arc::clone(&self.peer_senders);
                    let ev_tx = self.event_tx.clone();
                    let height_arc = Arc::clone(&self.best_height);
                    let gen_hash = self.config.genesis_hash;
                    let l_port = actual_addr.port();
                    let max_peers = self.config.max_peers;
                    let ping_secs = self.config.ping_interval_secs;
                    let require_auth = self.config.require_peer_auth;
                    let allowed_comm = Arc::clone(&allowed_committee_arc);
                    let inflight_ref = Arc::clone(&dialing_in_flight);

                    tokio::spawn(async move {
                        struct InFlightGuard {
                            set: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
                            key: String,
                        }
                        impl Drop for InFlightGuard {
                            fn drop(&mut self) {
                                lock_unpoison(&self.set).remove(&self.key);
                            }
                        }
                        let dial_permit = dial_permit;
                        let _inflight_guard = InFlightGuard {
                            set: inflight_ref,
                            key: addr_key,
                        };

                        let is_banned = lock_unpoison(&p_book).is_banned(&addr);
                        if !is_banned {
                            {
                                let senders = p_senders.lock().await;
                                if senders.contains_key(&addr) || senders.len() >= max_peers {
                                    return;
                                }
                            }

                            let connect_res = tokio::time::timeout(
                                std::time::Duration::from_secs(15),
                                TcpStream::connect(addr),
                            )
                            .await;
                            // AUD12-B03: Liberar el permiso en cuanto finaliza el dial TCP.
                            drop(dial_permit);

                            if let Ok(Ok(stream)) = connect_res {
                                let conn = FramedConnection::new(stream, addr);
                                let _ = Self::handle_outbound_connection(
                                    conn,
                                    addr,
                                    gen_hash,
                                    l_port,
                                    height_arc,
                                    p_book,
                                    g_engine,
                                    p_senders,
                                    ev_tx,
                                    max_peers,
                                    ping_secs,
                                    require_auth,
                                    allowed_comm,
                                )
                                .await;
                            }
                        }
                    });
                }
                NetworkCommand::ConnectEndpoint { ref endpoint }
                | NetworkCommand::ConnectPublicEndpoint { ref endpoint } => {
                    let allow_non_global =
                        matches!(command, NetworkCommand::ConnectEndpoint { .. });
                    let endpoint = endpoint.clone();
                    let Ok(dial_permit) = outbound_dial_semaphore.clone().try_acquire_owned() else {
                        continue;
                    };
                    let canonical_key = canonical_dial_key(&endpoint);
                    {
                        let mut inflight = lock_unpoison(&dialing_in_flight);
                        if !inflight.insert(canonical_key.clone()) {
                            drop(dial_permit);
                            continue;
                        }
                    }

                    let p_book = Arc::clone(&self.peer_book);
                    let g_engine = Arc::clone(&self.gossip_engine);
                    let p_senders = Arc::clone(&self.peer_senders);
                    let ev_tx = self.event_tx.clone();
                    let height_arc = Arc::clone(&self.best_height);
                    let gen_hash = self.config.genesis_hash;
                    let l_port = actual_addr.port();
                    let max_peers = self.config.max_peers;
                    let ping_secs = self.config.ping_interval_secs;
                    let transport_mode = self.config.transport_mode();
                    let i2p_sam_addr = self.config.i2p_sam_addr.clone();
                    let i2p_session_id = self
                        .config
                        .i2p_session_id
                        .clone()
                        .or_else(|| Some(format!("rots_p2p_{}", actual_addr.port())));
                    let require_auth = self.config.require_peer_auth;
                    let allowed_comm = Arc::clone(&allowed_committee_arc);
                    let inflight_ref = Arc::clone(&dialing_in_flight);

                    tokio::spawn(async move {
                        struct InFlightGuard {
                            set: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
                            key: String,
                        }
                        impl Drop for InFlightGuard {
                            fn drop(&mut self) {
                                lock_unpoison(&self.set).remove(&self.key);
                            }
                        }
                        let dial_permit = dial_permit;
                        let _inflight_guard = InFlightGuard {
                            set: inflight_ref,
                            key: canonical_key,
                        };

                        // AUD-A05: Resolver dirección esperada y verificar baneo / duplicado ANTES de abrir socket o circuito Tor/I2P
                        let pre_addr: Option<SocketAddr> = if let Ok(parsed_addr) = endpoint.parse::<SocketAddr>() {
                            Some(parsed_addr)
                        } else if let Ok((host, port, is_onion)) = PeerConnector::parse_endpoint(&endpoint) {
                            if is_onion {
                                Some(PeerConnector::derive_virtual_addr(&host, port))
                            } else if PeerConnector::is_valid_i2p_b32_host(&host) {
                                Some(PeerConnector::derive_i2p_virtual_addr(&host, port))
                            } else {
                                None
                            }
                        } else {
                            None
                        };

                        if let Some(addr) = pre_addr {
                            if lock_unpoison(&p_book).is_banned(&addr) {
                                return;
                            }
                            let senders = p_senders.lock().await;
                            if senders.contains_key(&addr) || senders.len() >= max_peers {
                                return;
                            }
                        } else {
                            let current_peers = p_senders.lock().await.len();
                            if current_peers >= max_peers {
                                return;
                            }
                        }

                        let dial_result = PeerConnector::connect_with_transport_and_scope(
                            &endpoint,
                            transport_mode,
                            i2p_sam_addr.as_deref(),
                            i2p_session_id.as_deref(),
                            allow_non_global,
                        )
                        .await;
                        // AUD10-A02: Liberar el permiso de marcación en cuanto termina el dial TCP/Tor/I2P,
                        // para que el semáforo nunca quede retenido durante `run_peer_session`.
                        drop(dial_permit);

                        match dial_result {
                            Ok((stream, peer_addr)) => {
                                let is_banned = lock_unpoison(&p_book).is_banned(&peer_addr);
                                if !is_banned {
                                    let conn = FramedConnection::new(stream, peer_addr);
                                    let _ = Self::handle_outbound_connection(
                                        conn,
                                        peer_addr,
                                        gen_hash,
                                        l_port,
                                        height_arc,
                                        p_book,
                                        g_engine,
                                        p_senders,
                                        ev_tx,
                                        max_peers,
                                        ping_secs,
                                        require_auth,
                                        allowed_comm,
                                    )
                                    .await;
                                }
                            }
                            Err(e) => {
                                eprintln!("  [P2P Tor/IP] No se pudo conectar al peer {}: {}", endpoint, e);
                            }
                        }
                    });
                }
                NetworkCommand::DisconnectPeer { addr } => {
                    lock_unpoison(&self.peer_book).mark_disconnected(&addr);
                    let removed = {
                        let mut senders = self.peer_senders.lock().await;
                        senders.remove(&addr).is_some()
                    };
                    if removed {
                        // AUD7-A03: Nunca bloquear el despachador de comandos en `event_tx.send().await`.
                        let _ = self.event_tx.try_send(NetworkEvent::PeerDisconnected { addr });
                    }
                }
                NetworkCommand::BanPeer { addr, reason } => {
                    lock_unpoison(&self.peer_book).ban(addr, reason);
                    let cip = PeerBook::canonical_ip(addr.ip());
                    let ban_by_ip = !cip.is_loopback() || PeerBook::is_virtual_overlay_ip(cip);
                    let removed_addrs: Vec<SocketAddr> = {
                        let mut senders = self.peer_senders.lock().await;
                        let to_remove: Vec<SocketAddr> = senders
                            .keys()
                            .copied()
                            .filter(|k| {
                                let kcip = PeerBook::canonical_ip(k.ip());
                                if ban_by_ip {
                                    kcip == cip
                                } else {
                                    kcip == cip && k.port() == addr.port()
                                }
                            })
                            .collect();
                        for k in &to_remove {
                            senders.remove(k);
                        }
                        to_remove
                    };
                    for removed_addr in removed_addrs {
                        // AUD7-A03: Nunca bloquear el despachador de comandos en `event_tx.send().await`.
                        let _ = self
                            .event_tx
                            .try_send(NetworkEvent::PeerDisconnected { addr: removed_addr });
                    }
                }
                NetworkCommand::UpdateLocalHeight(height) => {
                    self.update_local_height(height);
                }
                NetworkCommand::SubscribeTopics(topics) => {
                    let filtered: Vec<u8> = topics.into_iter().filter(|&t| t <= 63).collect();
                    let normalized = {
                        let mut engine = lock_unpoison(&self.gossip_engine);
                        engine.set_subscribed_topics(&filtered);
                        engine.subscribed_topics_list()
                    };
                    let msg = NetworkMessage::SubscribeTopics { topics: normalized };
                    self.broadcast_message_for_topic(0, &msg, None).await;
                }
                NetworkCommand::BroadcastForTopic { topic, message } => {
                    if topic <= 63 {
                        {
                            let mut engine = lock_unpoison(&self.gossip_engine);
                            // A-10: Aislamiento estricto por tópico (no escribir en recent_payloads para topic != 0)
                            engine.register_outbound_for_topic(topic, &message);
                        }
                        self.broadcast_message_for_topic(topic, &message, None).await;
                    }
                }
            }
        }

        Ok(())
    }

    /// Transmite un mensaje en el tópico global/Beacon (`0`) a los peers conectados sin bloqueo.
    async fn broadcast_message(&self, msg: &NetworkMessage, exclude: Option<SocketAddr>) {
        self.broadcast_message_for_topic(0, msg, exclude).await;
    }

    /// Transmite un mensaje únicamente a los peers suscritos al tópico de shard `topic` (`0..=63`).
    /// Aplica GossipSub (`D = 4` en Tor, `D = 6` en red directa + anuncios `IHave { topic, .. }` con `topic = ShardId`)
    /// y registra el payload en `GossipEngine` aislado por `topic`.
    async fn broadcast_message_for_topic(
        &self,
        topic: u8,
        msg: &NetworkMessage,
        exclude: Option<SocketAddr>,
    ) {
        if topic > 63 {
            return;
        }
        let inner_msg = match msg {
            NetworkMessage::TopicEnvelope { payload, .. } => payload.as_ref(),
            other => other,
        };
        lock_unpoison(&self.gossip_engine).cache_payload_for_topic(topic, inner_msg);
        let wire_msg = if topic == 0 {
            inner_msg.clone()
        } else {
            NetworkMessage::TopicEnvelope {
                topic,
                payload: Box::new(inner_msg.clone()),
            }
        };

        // NET-03: Orden canónico de adquisición -> peer_book primero, peer_senders último.
        let (auth_filter, topic_subscribers): (
            Option<HashMap<SocketAddr, Option<Hash512>>>,
            Option<std::collections::HashSet<SocketAddr>>,
        ) = {
            let book = lock_unpoison(&self.peer_book);
            let auth = if self.config.require_peer_auth {
                let mut map = HashMap::new();
                for addr in book.active_peers() {
                    if book.is_authenticated(&addr) {
                        map.insert(addr, book.authenticated_validator_id(&addr));
                    }
                }
                Some(map)
            } else {
                None
            };
            let subs = if topic != 0 {
                let mut set = std::collections::HashSet::new();
                for addr in book.active_peers() {
                    if book.is_peer_subscribed(&addr, topic) {
                        set.insert(addr);
                    }
                }
                Some(set)
            } else {
                None
            };
            (auth, subs)
        };

        let mut targets: Vec<(SocketAddr, PeerTxChannels)> = {
            let senders_guard = self.peer_senders.lock().await;
            let mut seen_validators: std::collections::HashSet<Hash512> =
                std::collections::HashSet::new();
            senders_guard
                .iter()
                .filter(|(addr, _)| Some(**addr) != exclude)
                .filter(|(addr, _)| {
                    if let Some(ref subs) = topic_subscribers {
                        if !subs.contains(*addr) {
                            return false;
                        }
                    }
                    if let Some(ref allowed) = auth_filter {
                        match allowed.get(*addr) {
                            Some(Some(val_id)) => seen_validators.insert(*val_id),
                            Some(None) => true,
                            None => false,
                        }
                    } else {
                        true
                    }
                })
                .map(|(addr, sender)| (*addr, sender.clone()))
                .collect()
        };

        let is_heavy_gossip = matches!(
            inner_msg,
            NetworkMessage::GossipTx { .. }
                | NetworkMessage::GossipEncryptedTx { .. }
                | NetworkMessage::GossipCompactBlock { .. }
                | NetworkMessage::GossipQc { .. }
                | NetworkMessage::GossipBlock { .. }
        );
        let mesh_d: usize = if self.config.tor_only || self.config.i2p_only { 4 } else { 6 };
        let gossip_short_id = if is_heavy_gossip && targets.len() > mesh_d {
            GossipEngine::compute_message_id(inner_msg).map(|id| GossipEngine::short_id(&id))
        } else {
            None
        };

        if let Some(sid) = gossip_short_id {
            targets.sort_unstable_by(|(a, _), (b, _)| {
                let mut ba = Vec::with_capacity(48);
                ba.extend_from_slice(&sid);
                ba.extend_from_slice(a.to_string().as_bytes());
                let ha = rots_crypto_hash::hash512(&ba);

                let mut bb = Vec::with_capacity(48);
                bb.extend_from_slice(&sid);
                bb.extend_from_slice(b.to_string().as_bytes());
                let hb = rots_crypto_hash::hash512(&bb);
                ha.as_bytes().cmp(hb.as_bytes())
            });
        }

        for (idx, (_addr, sender)) in targets.into_iter().enumerate() {
            let _ = if let Some(sid) = gossip_short_id {
                if idx < mesh_d {
                    let res = sender.try_send_prioritized(wire_msg.clone());
                    if res == PeerSendOutcome::DroppedCongested {
                        sender.try_send_prioritized(NetworkMessage::IHave {
                            topic,
                            ids: vec![sid],
                        })
                    } else {
                        res
                    }
                } else {
                    sender.try_send_prioritized(NetworkMessage::IHave {
                        topic,
                        ids: vec![sid],
                    })
                }
            } else {
                sender.try_send_prioritized(wire_msg.clone())
            };
        }
        // AUD5-A01: La baja de `peer_senders` y `mark_disconnected` se centraliza en `run_peer_session`.
    }

    /// Gestiona el ciclo de vida de una conexión entrante tras aceptar el socket.
    #[allow(clippy::too_many_arguments)]
    async fn handle_inbound_connection(
        mut conn: FramedConnection,
        remote_addr: SocketAddr,
        expected_genesis: Hash512,
        listen_port: u16,
        best_height: Arc<AtomicU64>,
        peer_book: Arc<std::sync::Mutex<PeerBook>>,
        gossip_engine: Arc<std::sync::Mutex<GossipEngine>>,
        peer_senders: Arc<Mutex<HashMap<SocketAddr, PeerTxChannels>>>,
        event_tx: mpsc::Sender<NetworkEvent>,
        max_peers: usize,
        ping_interval_secs: u64,
        require_peer_auth: bool,
        allowed_committee_ids: Arc<Vec<Hash512>>,
    ) -> Result<(), NetworkError> {
        conn.perform_pqc_key_exchange_responder().await?;

        let handshake_msg = conn.recv_message_with_limit(4096).await?;
        let (_peer_version, peer_listen_port, peer_genesis, peer_best_height) = match handshake_msg {
            NetworkMessage::Handshake {
                version,
                listen_port,
                genesis_hash,
                best_height,
            } => (version, listen_port, genesis_hash, best_height),
            _ => {
                return Err(NetworkError::HandshakeFailed(
                    "Se esperaba mensaje Handshake inicial".into(),
                ));
            }
        };

        if peer_genesis != expected_genesis {
            let _ = conn
                .send_message(&NetworkMessage::HandshakeAck {
                    success: false,
                    message: "Hash de Génesis incompatible".into(),
                })
                .await;
            return Err(NetworkError::HandshakeFailed("Génesis incompatible".into()));
        }

        let local_height = BlockHeight::new(best_height.load(Ordering::Acquire));
        conn.send_message(&NetworkMessage::Handshake {
            version: NETWORK_PROTOCOL_VERSION,
            listen_port,
            genesis_hash: expected_genesis,
            best_height: local_height,
        })
        .await?;

        conn.send_message(&NetworkMessage::HandshakeAck {
            success: true,
            message: "Handshake exitoso".into(),
        })
        .await?;

        let ack_msg = conn.recv_message_with_limit(4096).await?;
        match ack_msg {
            NetworkMessage::HandshakeAck { success, message } => {
                if !success {
                    return Err(NetworkError::HandshakeFailed(format!(
                        "Peer rechazó el handshake: {}",
                        message
                    )));
                }
            }
            _ => {
                return Err(NetworkError::HandshakeFailed(
                    "Se esperaba confirmación HandshakeAck".into(),
                ));
            }
        }

        Self::run_peer_session(
            conn,
            remote_addr,
            peer_listen_port,
            peer_best_height,
            true,
            peer_book,
            gossip_engine,
            peer_senders,
            event_tx,
            max_peers,
            ping_interval_secs,
            require_peer_auth,
            allowed_committee_ids,
        )
        .await
    }

    /// Gestiona el ciclo de vida de una conexión de salida iniciada hacia un peer remoto.
    #[allow(clippy::too_many_arguments)]
    async fn handle_outbound_connection(
        mut conn: FramedConnection,
        remote_addr: SocketAddr,
        expected_genesis: Hash512,
        listen_port: u16,
        best_height: Arc<AtomicU64>,
        peer_book: Arc<std::sync::Mutex<PeerBook>>,
        gossip_engine: Arc<std::sync::Mutex<GossipEngine>>,
        peer_senders: Arc<Mutex<HashMap<SocketAddr, PeerTxChannels>>>,
        event_tx: mpsc::Sender<NetworkEvent>,
        max_peers: usize,
        ping_interval_secs: u64,
        require_peer_auth: bool,
        allowed_committee_ids: Arc<Vec<Hash512>>,
    ) -> Result<(), NetworkError> {
        conn.perform_pqc_key_exchange_initiator().await?;

        let local_height = BlockHeight::new(best_height.load(Ordering::Acquire));
        conn.send_message(&NetworkMessage::Handshake {
            version: NETWORK_PROTOCOL_VERSION,
            listen_port,
            genesis_hash: expected_genesis,
            best_height: local_height,
        })
        .await?;

        let handshake_msg = conn.recv_message_with_limit(4096).await?;
        let (_peer_version, peer_listen_port, peer_genesis, peer_best_height) = match handshake_msg {
            NetworkMessage::Handshake {
                version,
                listen_port,
                genesis_hash,
                best_height,
            } => (version, listen_port, genesis_hash, best_height),
            _ => {
                return Err(NetworkError::HandshakeFailed(
                    "Se esperaba respuesta Handshake".into(),
                ));
            }
        };

        if peer_genesis != expected_genesis {
            return Err(NetworkError::HandshakeFailed("Génesis remoto incompatible".into()));
        }

        let ack_msg = conn.recv_message_with_limit(4096).await?;
        match ack_msg {
            NetworkMessage::HandshakeAck { success, message } => {
                if !success {
                    return Err(NetworkError::HandshakeFailed(format!(
                        "Peer remoto rechazó: {}",
                        message
                    )));
                }
            }
            _ => {
                return Err(NetworkError::HandshakeFailed(
                    "Se esperaba HandshakeAck".into(),
                ));
            }
        }

        conn.send_message(&NetworkMessage::HandshakeAck {
            success: true,
            message: "Conexión saliente confirmada".into(),
        })
        .await?;

        Self::run_peer_session(
            conn,
            remote_addr,
            peer_listen_port,
            peer_best_height,
            false,
            peer_book,
            gossip_engine,
            peer_senders,
            event_tx,
            max_peers,
            ping_interval_secs,
            require_peer_auth,
            allowed_committee_ids,
        )
        .await
    }

    /// AUD10-A06: Re-verifica bajo `peer_senders` + `peer_book` que el peer siga `Active` y no baneado
    /// antes de registrar su canal de envío, evitando que un baneo concurrente durante el handshake
    /// deje registrada una sesión viva o sobrescriba `Banned` con `Disconnected`.
    async fn register_peer_sender(
        peer_senders: &Arc<tokio::sync::Mutex<HashMap<SocketAddr, PeerTxChannels>>>,
        peer_book: &Arc<std::sync::Mutex<PeerBook>>,
        remote_addr: SocketAddr,
        outbound_tx: PeerTxChannels,
        max_peers: usize,
    ) -> Result<(), (NetworkError, bool)> {
        let mut senders = peer_senders.lock().await;
        let still_active = {
            let book = lock_unpoison(peer_book);
            !book.is_banned(&remote_addr)
                && book
                    .get_peer(&remote_addr)
                    .is_some_and(|p| p.status == crate::peer::PeerStatus::Active)
        };
        if !still_active {
            Err((
                NetworkError::HandshakeFailed(
                    "Peer baneado o desconectado durante el registro de sesión".into(),
                ),
                true,
            ))
        } else if senders.contains_key(&remote_addr) {
            Err((
                NetworkError::HandshakeFailed(
                    "Ya existe una sesión activa para este peer".into(),
                ),
                true,
            ))
        } else if senders.len() >= max_peers {
            Err((NetworkError::MaxPeersReached, false))
        } else {
            senders.insert(remote_addr, outbound_tx);
            Ok(())
        }
    }

    /// Ejecuta la sesión bidireccional cancel-safe de un peer conectado.
    #[allow(clippy::too_many_arguments)]
    async fn run_peer_session(
        conn: FramedConnection,
        remote_addr: SocketAddr,
        peer_listen_port: u16,
        peer_best_height: BlockHeight,
        is_inbound: bool,
        peer_book: Arc<std::sync::Mutex<PeerBook>>,
        gossip_engine: Arc<std::sync::Mutex<GossipEngine>>,
        peer_senders: Arc<Mutex<HashMap<SocketAddr, PeerTxChannels>>>,
        event_tx: mpsc::Sender<NetworkEvent>,
        max_peers: usize,
        ping_interval_secs: u64,
        require_peer_auth: bool,
        allowed_committee_ids: Arc<Vec<Hash512>>,
    ) -> Result<(), NetworkError> {
        let session_transcript = conn.session_transcript();
        let (crit_tx, mut crit_rx) = mpsc::channel::<QueuedFrame>(CRITICAL_QUEUE_CAPACITY);
        let (norm_tx, mut norm_rx) = mpsc::channel::<QueuedFrame>(NORMAL_QUEUE_CAPACITY);
        let (bulk_tx, mut bulk_rx) = mpsc::channel::<QueuedFrame>(BULK_QUEUE_CAPACITY);
        let outbound_tx = PeerTxChannels {
            critical: crit_tx,
            normal: norm_tx,
            bulk: bulk_tx,
            queued_bytes: Arc::new(AtomicUsize::new(0)),
        };
        let weak_outbound_tx = outbound_tx.downgrade();
        // A-01: Re-verificar baneo antes de insertar en peer_senders (cierra TOCTOU durante el handshake)
        if lock_unpoison(&peer_book).is_banned(&remote_addr) {
            return Err(NetworkError::HandshakeFailed(
                "Peer baneado durante la negociación del handshake".into(),
            ));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // AUD7-M05: Promocionar en `peer_book` ANTES de insertar en `peer_senders`
        // (orden canónico NET-03 `peer_book -> peer_senders`) para impedir fugas `Active` ante `DisconnectPeer`.
        let activated = lock_unpoison(&peer_book).mark_active_with_meta(
            remote_addr,
            peer_listen_port,
            peer_best_height,
            now,
            is_inbound,
            session_transcript,
        );
        if !activated {
            return Err(NetworkError::HandshakeFailed(
                "Peer baneado o PeerBook saturado durante activación de sesión".into(),
            ));
        }

        let insert_res = Self::register_peer_sender(
            &peer_senders,
            &peer_book,
            remote_addr,
            outbound_tx.clone(),
            max_peers,
        )
        .await;
        if let Err((err, is_duplicate)) = insert_res {
            // AUD9-A10: Nunca llamar a `mark_disconnected` cuando el rechazo sea por sesión duplicada ya activa.
            if !is_duplicate {
                lock_unpoison(&peer_book).mark_disconnected(&remote_addr);
            }
            return Err(err);
        }

        // C-NET-01: Emitir desafío criptográfico aleatorio de 32 bytes inmediatamente tras el handshake ML-KEM
        if require_peer_auth {
            use rand_core::{OsRng, RngCore};
            let mut challenge_nonce = [0u8; 32];
            OsRng.fill_bytes(&mut challenge_nonce);
            let nonce_vec = challenge_nonce.to_vec();
            lock_unpoison(&peer_book).set_challenge_nonce(&remote_addr, nonce_vec.clone());
            let _ = outbound_tx.try_send_prioritized(NetworkMessage::HandshakeChallenge { nonce: nonce_vec });
        }
        // Anunciar tópicos de shard suscritos solo tras autenticar si `require_peer_auth` está activo (AUD4-A05)
        if !require_peer_auth {
            let local_topics = lock_unpoison(&gossip_engine).subscribed_topics_list();
            let _ = outbound_tx.try_send_prioritized(NetworkMessage::SubscribeTopics {
                topics: local_topics,
            });
        }
        drop(outbound_tx);

        // Si no se exige autenticación PQC post-handshake, notificar PeerConnected de inmediato.
        // Si `require_peer_auth` está activo, `PeerConnected` se emite al completar `HandshakeChallengeResponse`
        // para garantizar que `GetBlocks`/`GetPeers` iniciales nunca sean descartados por `!is_authenticated`.
        if !require_peer_auth {
            let _ = event_tx
                .send(NetworkEvent::PeerConnected {
                    addr: remote_addr,
                    best_height: peer_best_height,
                })
                .await;
        }

        let is_virtual_overlay =
            PeerBook::is_virtual_overlay_ip(PeerBook::canonical_ip(remote_addr.ip()));
        let read_timeout_secs = if is_virtual_overlay {
            ping_interval_secs.saturating_mul(5).max(90)
        } else {
            ping_interval_secs.saturating_mul(3).max(45)
        };
        let (mut reader, mut writer) =
            conn.into_split(std::time::Duration::from_secs(read_timeout_secs));
        let (writer_done_tx, mut writer_done_rx) = tokio::sync::oneshot::channel::<NetworkError>();

        let writer_handle = tokio::spawn(async move {
            let mut ping_nonce: u64 = 1;
            let ping_secs = ping_interval_secs.max(1);
            let mut ping_interval =
                tokio::time::interval(std::time::Duration::from_secs(ping_secs));
            ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ping_interval.tick().await;
            let mut pending_bulk_chunks: VecDeque<NetworkFrame> = VecDeque::new();

            let err = loop {
                if let Some(next_chunk) = pending_bulk_chunks.pop_front() {
                    match crit_rx.try_recv() {
                        Ok(crit_msg) => {
                            pending_bulk_chunks.push_front(next_chunk);
                            if let Err(e) = writer.send_message(crit_msg.message()).await {
                                break e;
                            }
                            continue;
                        }
                        Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                            break NetworkError::ConnectionClosed;
                        }
                        Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {}
                    }
                    match norm_rx.try_recv() {
                        Ok(norm_msg) => {
                            pending_bulk_chunks.push_front(next_chunk);
                            if let Err(e) = writer.send_message(norm_msg.message()).await {
                                break e;
                            }
                            continue;
                        }
                        Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                            break NetworkError::ConnectionClosed;
                        }
                        Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {}
                    }
                    if let Err(e) = writer.send_frame(&next_chunk).await {
                        break e;
                    }
                    continue;
                }

                if ping_interval_secs > 0 {
                    tokio::select! {
                        biased;
                        crit_opt = crit_rx.recv() => {
                            match crit_opt {
                                Some(msg) => {
                                    if let Err(e) = writer.send_message(msg.message()).await {
                                        break e;
                                    }
                                }
                                None => break NetworkError::ConnectionClosed,
                            }
                        }
                        norm_opt = norm_rx.recv() => {
                            match norm_opt {
                                Some(msg) => {
                                    if let Err(e) = writer.send_message(msg.message()).await {
                                        break e;
                                    }
                                }
                                None => break NetworkError::ConnectionClosed,
                            }
                        }
                        bulk_opt = bulk_rx.recv() => {
                            match bulk_opt {
                                Some(msg) => {
                                    match writer.prepare_chunked_frames(msg.message()) {
                                        Ok(frames) => {
                                            pending_bulk_chunks.extend(frames);
                                        }
                                        Err(e) => break e,
                                    }
                                }
                                None => break NetworkError::ConnectionClosed,
                            }
                        }
                        _ = ping_interval.tick() => {
                            let nonce = ping_nonce;
                            ping_nonce = ping_nonce.wrapping_add(1);
                            if let Err(e) = writer.send_message(&NetworkMessage::Ping { nonce }).await {
                                break e;
                            }
                        }
                    }
                } else {
                    tokio::select! {
                        biased;
                        crit_opt = crit_rx.recv() => {
                            match crit_opt {
                                Some(msg) => {
                                    if let Err(e) = writer.send_message(msg.message()).await {
                                        break e;
                                    }
                                }
                                None => break NetworkError::ConnectionClosed,
                            }
                        }
                        norm_opt = norm_rx.recv() => {
                            match norm_opt {
                                Some(msg) => {
                                    if let Err(e) = writer.send_message(msg.message()).await {
                                        break e;
                                    }
                                }
                                None => break NetworkError::ConnectionClosed,
                            }
                        }
                        bulk_opt = bulk_rx.recv() => {
                            match bulk_opt {
                                Some(msg) => {
                                    match writer.prepare_chunked_frames(msg.message()) {
                                        Ok(frames) => {
                                            pending_bulk_chunks.extend(frames);
                                        }
                                        Err(e) => break e,
                                    }
                                }
                                None => break NetworkError::ConnectionClosed,
                            }
                        }
                    }
                }
            };
            let _ = writer_done_tx.send(err);
        });

        // ALTA-04: Deadline estricto de autenticación PQC para impedir retención indefinida de slots vía Ping/Pong
        let auth_timeout_secs = if is_virtual_overlay { 20 } else { 10 };
        let auth_deadline = tokio::time::sleep(std::time::Duration::from_secs(auth_timeout_secs));
        tokio::pin!(auth_deadline);
        let mut auth_deadline_checked = !require_peer_auth;

        let loop_err: NetworkError = loop {
            tokio::select! {
                _ = &mut auth_deadline, if !auth_deadline_checked => {
                    auth_deadline_checked = true;
                    if !lock_unpoison(&peer_book).is_authenticated(&remote_addr) {
                        break NetworkError::ConnectionClosed;
                    }
                }
                inbound_result = reader.recv_message() => {
                    match inbound_result {
                        Ok(msg) => {
                            let mut should_disconnect = false;
                            Self::process_peer_message(
                                msg,
                                remote_addr,
                                &peer_book,
                                &gossip_engine,
                                &peer_senders,
                                &event_tx,
                                &weak_outbound_tx,
                                require_peer_auth,
                                &allowed_committee_ids,
                                session_transcript,
                                &mut should_disconnect,
                            ).await;
                            // AUD5-M01: Desactivar `auth_deadline` en cuanto el peer autentica para evitar
                            // violación de cancel-safety sobre `reader.recv_message()` al expirar el timer.
                            if !auth_deadline_checked
                                && lock_unpoison(&peer_book).is_authenticated(&remote_addr)
                            {
                                auth_deadline_checked = true;
                            }
                            // AUD5-A01: Si la sesión fue rechazada/expulsada, salir del bucle para que
                            // el bloque único de limpieza ejecute `senders.remove` + `mark_disconnected`.
                            if should_disconnect {
                                break NetworkError::ConnectionClosed;
                            }
                            if require_peer_auth {
                                let still_present = peer_senders
                                    .lock()
                                    .await
                                    .get(&remote_addr)
                                    .map(|s| s.same_session(&weak_outbound_tx))
                                    .unwrap_or(false);
                                if !still_present {
                                    break NetworkError::ConnectionClosed;
                                }
                            }
                        }
                        Err(e) => {
                            break e;
                        }
                    }
                }
                writer_res = &mut writer_done_rx => {
                    break writer_res.unwrap_or(NetworkError::ConnectionClosed);
                }
            }
        };

        writer_handle.abort();

        let removed = {
            let mut senders = peer_senders.lock().await;
            let is_same = senders
                .get(&remote_addr)
                .map(|s| s.same_session(&weak_outbound_tx))
                .unwrap_or(false);
            if is_same {
                senders.remove(&remote_addr);
                true
            } else {
                false
            }
        };
        if removed {
            lock_unpoison(&peer_book).mark_disconnected(&remote_addr);
            let _ = event_tx
                .send(NetworkEvent::PeerDisconnected { addr: remote_addr })
                .await;
        }

        Err(loop_err)
    }

    /// Procesa un mensaje recibido desde un peer.
    /// NO reenvía gossip a ciegas antes de que la capa de consenso/mempool valide criptográficamente el mensaje.
    #[allow(clippy::too_many_arguments)]
    async fn process_peer_message(
        msg: NetworkMessage,
        from_addr: SocketAddr,
        peer_book: &Arc<std::sync::Mutex<PeerBook>>,
        gossip_engine: &Arc<std::sync::Mutex<GossipEngine>>,
        peer_senders: &Arc<Mutex<HashMap<SocketAddr, PeerTxChannels>>>,
        event_tx: &mpsc::Sender<NetworkEvent>,
        weak_outbound_tx: &WeakPeerTxChannels,
        require_peer_auth: bool,
        allowed_committee_ids: &[Hash512],
        session_transcript: Option<Hash512>,
        should_disconnect: &mut bool,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let is_authenticated = {
            let mut book = lock_unpoison(peer_book);
            book.update_last_seen(&from_addr, now);
            book.is_authenticated(&from_addr)
        };

        // Si `require_peer_auth` está activo, solo permitir control/handshake hasta que se autentique;
        // expulsar inmediatamente si un peer no autenticado intenta enviar tráfico de protocolo (ALTA-04).
        if require_peer_auth
            && !is_authenticated
            && !matches!(
                msg,
                NetworkMessage::Ping { .. }
                    | NetworkMessage::Pong { .. }
                    | NetworkMessage::Handshake { .. }
                    | NetworkMessage::HandshakeAck { .. }
                    | NetworkMessage::HandshakeChallenge { .. }
                    | NetworkMessage::HandshakeChallengeResponse { .. }
            )
        {
            // AUD5-A01: Señalar desconexión para que `run_peer_session` ejecute `remove` + `mark_disconnected`.
            *should_disconnect = true;
            return;
        }

        // ALTA-01 / CRIT-01: Desempaquetar `TopicEnvelope` validando rango `1..=63` y suscripción local
        let (effective_topic, msg) = match msg {
            NetworkMessage::TopicEnvelope { topic, payload } => {
                if topic == 0 || topic > 63 {
                    return;
                }
                if !lock_unpoison(gossip_engine).is_subscribed(topic) {
                    return;
                }
                (topic, *payload)
            }
            other => (0u8, other),
        };

        let wrap_event = |ev: NetworkEvent| -> NetworkEvent {
            if effective_topic == 0 {
                ev
            } else {
                NetworkEvent::ShardEvent {
                    shard_id: rots_consensus_types::ShardId::new(effective_topic as u16),
                    event: Box::new(ev),
                }
            }
        };

        match msg {
            NetworkMessage::TopicEnvelope { .. } => {}
            NetworkMessage::Ping { nonce } => {
                if let Some(tx) = weak_outbound_tx.upgrade() {
                    let _ = tx.try_send_prioritized(NetworkMessage::Pong { nonce });
                }
            }
            NetworkMessage::Pong { .. } => {}
            NetworkMessage::GossipTx { tx } => {
                if tx.is_coinbase()
                    || tx.inputs.is_empty()
                    || tx.outputs.is_empty()
                    || tx.size_bytes() > 4_000_000
                {
                    return;
                }

                let is_new = lock_unpoison(gossip_engine).process_inbound_for_topic(
                    effective_topic,
                    &NetworkMessage::GossipTx { tx: tx.clone() },
                );
                if is_new {
                    let _ = event_tx
                        .send(wrap_event(NetworkEvent::TxReceived {
                            tx,
                            from: from_addr,
                        }))
                        .await;
                }
            }
            NetworkMessage::GossipBlock { block } => {
                if block.transactions.is_empty()
                    || !block.transactions[0].is_coinbase()
                    || !block.verify_merkle_root()
                {
                    return;
                }

                let is_new = lock_unpoison(gossip_engine).process_inbound_for_topic(
                    effective_topic,
                    &NetworkMessage::GossipBlock {
                        block: block.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(wrap_event(NetworkEvent::BlockReceived {
                            block,
                            from: from_addr,
                        }))
                        .await;
                }
            }
            NetworkMessage::GossipVote { vote } => {
                if vote.signature.len() < 64
                    || vote.voter.is_zero()
                    || vote.block_hash.is_zero()
                    || vote.height.as_u64() == 0
                {
                    return;
                }

                let is_new = lock_unpoison(gossip_engine).process_inbound_for_topic(
                    effective_topic,
                    &NetworkMessage::GossipVote { vote: vote.clone() },
                );
                if is_new {
                    let _ = event_tx
                        .send(wrap_event(NetworkEvent::VoteReceived {
                            vote,
                            from: from_addr,
                        }))
                        .await;
                }
            }
            NetworkMessage::GossipQc { qc } => {
                if qc.signatures.is_empty() && !qc.is_genesis() {
                    return;
                }

                let is_new = lock_unpoison(gossip_engine).process_inbound_for_topic(
                    effective_topic,
                    &NetworkMessage::GossipQc { qc: qc.clone() },
                );
                if is_new {
                    let _ = event_tx
                        .send(wrap_event(NetworkEvent::QcReceived {
                            qc,
                            from: from_addr,
                        }))
                        .await;
                }
            }
            NetworkMessage::GossipCrList { cr_list: _ } => {
                // Las crLists sin firma de validador no se reenvían ni amplifican por gossip.
            }
            NetworkMessage::GossipSignedCrList { signed_cr_list } => {
                if signed_cr_list.signature.len() < 64 || signed_cr_list.validator_id.is_zero() {
                    return;
                }
                let is_new = lock_unpoison(gossip_engine).process_inbound_for_topic(
                    effective_topic,
                    &NetworkMessage::GossipSignedCrList {
                        signed_cr_list: signed_cr_list.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(wrap_event(NetworkEvent::SignedCrListReceived {
                            signed_cr_list,
                            from: from_addr,
                        }))
                        .await;
                }
            }
            NetworkMessage::GossipEncryptedTx { entry } => {
                if entry.declared_spent_outpoints.is_empty()
                    || !entry.decryption_shares.is_empty()
                    || entry.ownership_proofs.len() != entry.declared_spent_outpoints.len()
                {
                    return;
                }
                let is_new = lock_unpoison(gossip_engine).process_inbound_for_topic(
                    effective_topic,
                    &NetworkMessage::GossipEncryptedTx {
                        entry: entry.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(wrap_event(NetworkEvent::EncryptedTxReceived {
                            entry,
                            from: from_addr,
                        }))
                        .await;
                }
            }
            NetworkMessage::GossipDecryptionShare { blind_id, share } => {
                if blind_id.is_zero() || share.participant_id == 0 {
                    return;
                }
                let is_new = lock_unpoison(gossip_engine).process_inbound_for_topic(
                    effective_topic,
                    &NetworkMessage::GossipDecryptionShare {
                        blind_id,
                        share: share.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(wrap_event(NetworkEvent::DecryptionShareReceived {
                            blind_id,
                            share,
                            from: from_addr,
                        }))
                        .await;
                }
            }
            NetworkMessage::GossipCompactBlock {
                header,
                coinbase,
                short_tx_ids,
            } => {
                if !coinbase.is_coinbase() || header.height.as_u64() == 0 {
                    return;
                }
                let is_new = lock_unpoison(gossip_engine).process_inbound_for_topic(
                    effective_topic,
                    &NetworkMessage::GossipCompactBlock {
                        header: header.clone(),
                        coinbase: coinbase.clone(),
                        short_tx_ids: short_tx_ids.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(wrap_event(NetworkEvent::CompactBlockReceived {
                            header,
                            coinbase,
                            short_tx_ids,
                            from: from_addr,
                        }))
                        .await;
                }
            }
            NetworkMessage::GetPeers => {
                let peers = lock_unpoison(peer_book).known_endpoints(32);
                if let Some(tx) = weak_outbound_tx.upgrade() {
                    let _ = tx.try_send_prioritized(NetworkMessage::PeersList { peers });
                }
            }
            NetworkMessage::PeersList { peers } => {
                // A-11: Filtrar endpoints PEX contra SSRF y envenenamiento de PeerBook
                // AUD10-A01: NO insertar en `peer_book.known_endpoints` aquí; el registro ocurre
                // únicamente vía `NetworkCommand::RegisterKnownEndpoint` tras completar el handshake.
                let valid_peers: Vec<String> = peers
                    .into_iter()
                    .filter(|ep| PeerConnector::is_valid_pex_endpoint(ep))
                    .collect();
                if !valid_peers.is_empty() {
                    let _ = event_tx
                        .send(NetworkEvent::PeersDiscovered {
                            peers: valid_peers,
                            from: from_addr,
                        })
                        .await;
                }
            }
            NetworkMessage::GetBlockTxs {
                block_hash,
                missing_indices,
            } => {
                let _ = event_tx
                    .send(wrap_event(NetworkEvent::GetBlockTxsRequested {
                        block_hash,
                        missing_indices,
                        from: from_addr,
                    }))
                    .await;
            }
            NetworkMessage::BlockTxsResponse {
                block_hash,
                transactions,
            } => {
                let _ = event_tx
                    .send(wrap_event(NetworkEvent::BlockTxsReceived {
                        block_hash,
                        transactions,
                        from: from_addr,
                    }))
                    .await;
            }
            NetworkMessage::GetBlocks { start_height, count } => {
                let _ = event_tx
                    .send(wrap_event(NetworkEvent::GetBlocksRequested {
                        start_height,
                        count,
                        from: from_addr,
                    }))
                    .await;
            }
            NetworkMessage::BlocksResponse { blocks } => {
                let _ = event_tx
                    .send(wrap_event(NetworkEvent::BlocksReceived {
                        blocks,
                        from: from_addr,
                    }))
                    .await;
            }
            NetworkMessage::Handshake { .. } | NetworkMessage::HandshakeAck { .. } => {}
            NetworkMessage::GossipTimeoutVote { timeout_vote } => {
                if timeout_vote.signature.len() < 64 || timeout_vote.voter_id.is_zero() {
                    return;
                }
                let is_new = lock_unpoison(gossip_engine).process_inbound_for_topic(
                    effective_topic,
                    &NetworkMessage::GossipTimeoutVote {
                        timeout_vote: timeout_vote.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(wrap_event(NetworkEvent::TimeoutVoteReceived {
                            timeout_vote,
                            from: from_addr,
                        }))
                        .await;
                }
            }
            NetworkMessage::GossipTimeoutCert { timeout_cert } => {
                if timeout_cert.signatures.is_empty() {
                    return;
                }
                let is_new = lock_unpoison(gossip_engine).process_inbound_for_topic(
                    effective_topic,
                    &NetworkMessage::GossipTimeoutCert {
                        timeout_cert: timeout_cert.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(wrap_event(NetworkEvent::TimeoutCertReceived {
                            timeout_cert,
                            from: from_addr,
                        }))
                        .await;
                }
            }
            NetworkMessage::GetStateSnapshot => {
                let _ = event_tx
                    .send(wrap_event(NetworkEvent::StateSnapshotRequested {
                        from: from_addr,
                    }))
                    .await;
            }
            NetworkMessage::StateSnapshotResponse {
                height,
                state_root,
                snapshot_bytes,
                header,
                quorum_cert,
                child_header,
                child_qc,
            } => {
                let _ = event_tx
                    .send(wrap_event(NetworkEvent::StateSnapshotReceived {
                        height,
                        state_root,
                        snapshot_bytes,
                        header,
                        quorum_cert,
                        child_header,
                        child_qc,
                        from: from_addr,
                    }))
                    .await;
            }
            NetworkMessage::HandshakeChallenge { nonce } => {
                let tr_bytes = session_transcript
                    .map(|h| *h.as_bytes())
                    .unwrap_or([0u8; 64]);
                let _ = event_tx
                    .send(NetworkEvent::ChallengeReceived {
                        nonce,
                        session_transcript: tr_bytes,
                        from: from_addr,
                    })
                    .await;
            }
            NetworkMessage::HandshakeChallengeResponse {
                signature,
                public_key,
                validator_id,
            } => {
                let computed_id = rots_crypto_hash::hash512(&public_key);
                let committee_ok = allowed_committee_ids.is_empty()
                    || allowed_committee_ids.contains(&computed_id);
                if computed_id.as_bytes() == validator_id.as_slice() && committee_ok {
                    let (nonce_opt, transcript_opt) = {
                        let mut book = lock_unpoison(peer_book);
                        let n = book.take_challenge_nonce(&from_addr);
                        let t = book.session_transcript(&from_addr);
                        (n, t)
                    };
                    // C-NET-01: Exigir OBLIGATORIAMENTE firma ligada al transcript ML-KEM-1024 (sin fallback clásico anti-MitM)
                    if let (Some(nonce), Some(tr)) = (nonce_opt, transcript_opt) {
                        let mut bound_buf =
                            Vec::with_capacity(18 + nonce.len() + validator_id.len() + 64);
                        bound_buf.extend_from_slice(b"rots_peer_auth_v2:");
                        bound_buf.extend_from_slice(&nonce);
                        bound_buf.extend_from_slice(&validator_id);
                        bound_buf.extend_from_slice(tr.as_bytes());
                        let bound_digest = rots_crypto_hash::hash512(&bound_buf);
                        if rots_consensus_types::Vote::verify_signature_bytes(
                            &public_key,
                            &signature,
                            bound_digest.as_bytes(),
                        )
                        .is_ok()
                        {
                            let (peer_height, duplicate_to_close) = {
                                let mut book = lock_unpoison(peer_book);
                                book.mark_authenticated_with_id(&from_addr, computed_id);
                                let h = book
                                    .get_peer(&from_addr)
                                    .map(|p| p.best_height)
                                    .unwrap_or(BlockHeight::GENESIS);
                                // Deduplicación determinista inbound/outbound por session_transcript:
                                // Ambos extremos comparten el mismo transcript ML-KEM; conservan el de menor hash.
                                let mut dup_addr: Option<SocketAddr> = None;
                                for active_addr in book.active_peers() {
                                    if active_addr != from_addr
                                        && book.authenticated_validator_id(&active_addr) == Some(computed_id)
                                    {
                                        if let Some(other_tr) = book.session_transcript(&active_addr) {
                                            if other_tr.as_bytes() < tr.as_bytes() {
                                                dup_addr = Some(from_addr);
                                            } else {
                                                dup_addr = Some(active_addr);
                                            }
                                        }
                                        break;
                                    }
                                }
                                (h, dup_addr)
                            };
                            if let Some(addr_to_drop) = duplicate_to_close {
                                if addr_to_drop == from_addr {
                                    *should_disconnect = true;
                                    return;
                                }
                                let dropped_other = {
                                    let mut senders = peer_senders.lock().await;
                                    senders.remove(&addr_to_drop).is_some()
                                };
                                if dropped_other {
                                    lock_unpoison(peer_book).mark_disconnected(&addr_to_drop);
                                    let _ = event_tx
                                        .send(NetworkEvent::PeerDisconnected { addr: addr_to_drop })
                                        .await;
                                }
                            }
                            if require_peer_auth {
                                // Enviar SubscribeTopics una vez completada la autenticación PQC (AUD4-A05)
                                if let Some(tx) = weak_outbound_tx.upgrade() {
                                    let local_topics =
                                        lock_unpoison(gossip_engine).subscribed_topics_list();
                                    let _ = tx.try_send_prioritized(NetworkMessage::SubscribeTopics {
                                        topics: local_topics,
                                    });
                                }
                                let _ = event_tx
                                    .send(NetworkEvent::PeerConnected {
                                        addr: from_addr,
                                        best_height: peer_height,
                                    })
                                    .await;
                            }
                            return;
                        }
                    }
                }
                // R2-A07 / AUD5-A01: Rechazar y expulsar inmediatamente al peer cuya respuesta de autenticación PQC falló
                // delegando la remoción y `mark_disconnected` al bloque de salida de `run_peer_session`.
                if require_peer_auth {
                    *should_disconnect = true;
                }
            }
            NetworkMessage::IHave { topic, ids } => {
                // Aislamiento estricto por tópico de shard (`0..=63`, sin bypass legado `< 0x10`)
                if topic <= 63 {
                    let missing: Vec<[u8; 32]> = {
                        let engine = lock_unpoison(gossip_engine);
                        engine.filter_ihave(topic, &ids)
                    };
                    if !missing.is_empty() {
                        if let Some(tx) = weak_outbound_tx.upgrade() {
                            let _ = tx.try_send_prioritized(NetworkMessage::IWant {
                                topic,
                                ids: missing,
                            });
                        }
                    }
                }
            }
            NetworkMessage::IWant { topic, ids } => {
                // Responder únicamente para tópicos de shard válidos (`0..=63`) en los que tanto
                // el nodo local como el peer remoto estén suscritos (cierra ALTA-01),
                // deduplicando `ids` y limitando a 16 ítems únicos por frame (anti-amplificación AUD4-A04).
                if topic <= 63 {
                    if topic != 0 && !lock_unpoison(peer_book).is_peer_subscribed(&from_addr, topic) {
                        return;
                    }
                    let payloads: Vec<NetworkMessage> = {
                        let engine = lock_unpoison(gossip_engine);
                        let mut seen_ids = std::collections::HashSet::with_capacity(ids.len().min(16));
                        ids.iter()
                            .filter(|id| seen_ids.insert(**id))
                            .take(16)
                            .filter_map(|id| engine.get_cached_payload_for_topic(topic, id))
                            .collect()
                    };
                    if let Some(tx) = weak_outbound_tx.upgrade() {
                        for msg in payloads {
                            let wire_msg = if topic == 0 {
                                msg
                            } else {
                                NetworkMessage::TopicEnvelope {
                                    topic,
                                    payload: Box::new(msg),
                                }
                            };
                            let _ = tx.try_send_prioritized(wire_msg);
                        }
                    }
                }
            }
            NetworkMessage::SubscribeTopics { topics } => {
                // Actualizar tópicos de shard suscritos por el peer remoto en PeerBook (A-01)
                lock_unpoison(peer_book).set_peer_subscribed_topics(&from_addr, &topics);
            }
        }
    }
}

#[cfg(test)]
mod topic_isolation_tests {
    use super::*;
    use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
    use rots_types::Amount;
    use std::time::Duration;

    fn pick_free_port() -> u16 {
        let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_l.local_addr().unwrap().port()
    }

    fn make_dummy_tx(tag: u8) -> Transaction {
        Transaction::new(
            1,
            vec![TxInput::new(
                OutPoint::new(Hash512::from_bytes([tag; 64]), 0),
                vec![tag; 16],
                vec![tag; 32],
            )],
            vec![TxOutput::new(
                Amount::from_atomic(1_000),
                Hash512::from_bytes([tag.wrapping_add(1); 64]),
            )],
            BlockHeight::new(1),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn test_three_nodes_p2p_topic_isolation_shard1_and_shard16() {
        let p1 = pick_free_port();
        let p2 = pick_free_port();
        let p3 = pick_free_port();

        let addr1: SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
        let addr2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
        let addr3: SocketAddr = format!("127.0.0.1:{p3}").parse().unwrap();

        let cfg = |addr| NetworkConfig {
            listen_addr: addr,
            genesis_hash: Hash512::from_bytes([0x42; 64]),
            ..NetworkConfig::default()
        };

        let (srv1, h1, _ev1) = NetworkServer::new(cfg(addr1), 64);
        let (srv2, h2, mut ev2) = NetworkServer::new(cfg(addr2), 64);
        let (srv3, h3, mut ev3) = NetworkServer::new(cfg(addr3), 64);

        let t1 = tokio::spawn(async move { let _ = srv1.run().await; });
        let t2 = tokio::spawn(async move { let _ = srv2.run().await; });
        let t3 = tokio::spawn(async move { let _ = srv3.run().await; });

        tokio::time::sleep(Duration::from_millis(120)).await;

        // Nodo 1 y Nodo 2 suscritos a {0, 1}; Nodo 3 suscrito solo a {0, 2}
        h1.subscribe_topics(vec![0, 1]).await.unwrap();
        h2.subscribe_topics(vec![0, 1]).await.unwrap();
        h3.subscribe_topics(vec![0, 2]).await.unwrap();

        // Conectar Nodo 1 -> Nodo 2 y Nodo 1 -> Nodo 3
        h1.connect_peer(addr2).await.unwrap();
        h1.connect_peer(addr3).await.unwrap();

        // Esperar eventos PeerConnected + propagación de SubscribeTopics
        let mut c2 = false;
        let mut c3 = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while (!c2 || !c3) && tokio::time::Instant::now() < deadline {
            tokio::select! {
                Some(ev) = ev2.recv(), if !c2 => {
                    if matches!(ev, NetworkEvent::PeerConnected { .. }) { c2 = true; }
                }
                Some(ev) = ev3.recv(), if !c3 => {
                    if matches!(ev, NetworkEvent::PeerConnected { .. }) { c3 = true; }
                }
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
        assert!(c2 && c3, "Los 3 nodos deben conectarse");
        tokio::time::sleep(Duration::from_millis(150)).await;

        // 1. Difundir TX en ShardId(1): debe llegar a Nodo 2 ({0, 1}) y NUNCA a Nodo 3 ({0, 2})
        let tx_s1 = make_dummy_tx(0x11);
        let tx_s1_id = tx_s1.tx_id();
        h1.broadcast_tx_for_topic(1, tx_s1).await.unwrap();

        let got_tx_s1_on_n2 = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(ev) = ev2.recv().await {
                if let NetworkEvent::ShardEvent { shard_id, event } = ev {
                    if shard_id == rots_consensus_types::ShardId::new(1) {
                        if let NetworkEvent::TxReceived { tx, .. } = *event {
                            if tx.tx_id() == tx_s1_id {
                                return true;
                            }
                        }
                    }
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(
            got_tx_s1_on_n2,
            "Nodo 2 (suscrito a Shard 1) debe recibir la TX etiquetada con ShardEvent(ShardId(1))"
        );

        // 2. Difundir TX en ShardId(16): NUNCA debe llegar a Nodo 3 ({0, 2}) ni a Nodo 2 ({0, 1})
        let tx_s16 = make_dummy_tx(0x22);
        h1.broadcast_tx_for_topic(16, tx_s16).await.unwrap();

        // 3. ALTA-01: Nodo 3 ({0, 2}) intenta extraer el payload de Shard 1 vía IWant(topic=1) e IWant(topic=0)
        let s1_short_id = GossipEngine::short_id(
            &GossipEngine::compute_message_id(&NetworkMessage::GossipTx {
                tx: make_dummy_tx(0x11),
            })
            .unwrap(),
        );
        let _ = h3
            .send_direct(
                addr1,
                NetworkMessage::IWant {
                    topic: 1,
                    ids: vec![s1_short_id],
                },
            )
            .await;
        let _ = h3
            .send_direct(
                addr1,
                NetworkMessage::IWant {
                    topic: 0,
                    ids: vec![s1_short_id],
                },
            )
            .await;

        // Verificar durante 250ms que Nodo 3 no recibió ninguna TX (ni directa, ni ShardEvent, ni por IWant)
        let n3_received_any_tx = tokio::time::timeout(Duration::from_millis(250), async {
            while let Some(ev) = ev3.recv().await {
                match ev {
                    NetworkEvent::TxReceived { .. } => return true,
                    NetworkEvent::ShardEvent { event, .. }
                        if matches!(*event, NetworkEvent::TxReceived { .. }) =>
                    {
                        return true;
                    }
                    _ => {}
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(
            !n3_received_any_tx,
            "Nodo 3 ({{0, 2}}) NO debe recibir tráfico de ShardId(1), ShardId(16) ni vía IWant cross-topic"
        );

        let n2_received_s16 = tokio::time::timeout(Duration::from_millis(200), async {
            while let Some(ev) = ev2.recv().await {
                match ev {
                    NetworkEvent::TxReceived { .. } => return true,
                    NetworkEvent::ShardEvent { event, .. }
                        if matches!(*event, NetworkEvent::TxReceived { .. }) =>
                    {
                        return true;
                    }
                    _ => {}
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(
            !n2_received_s16,
            "Nodo 2 ({{0, 1}}) NO debe recibir tráfico de ShardId(16)"
        );

        t1.abort();
        t2.abort();
        t3.abort();
    }

    /// AUD10-A06: Si un peer es baneado (o marcado desconectado) en la ventana entre `mark_active_with_meta`
    /// y la inserción en `peer_senders`, `register_peer_sender` debe rechazar el registro con
    /// `is_duplicate = true` (no sobrescribir `Banned`) y no insertar el canal en `peer_senders`.
    #[tokio::test]
    async fn test_aud10_a06_ban_during_handshake_prevents_session_registration() {
        let remote_addr: SocketAddr = "198.51.100.42:9001".parse().unwrap();
        let peer_book = Arc::new(std::sync::Mutex::new(PeerBook::new()));
        let peer_senders: Arc<tokio::sync::Mutex<HashMap<SocketAddr, PeerTxChannels>>> =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        assert!(lock_unpoison(&peer_book).mark_active_with_meta(
            remote_addr,
            9001,
            rots_types::BlockHeight::GENESIS,
            now,
            true,
            Some(rots_crypto_hash::Hash512::ZERO),
        ));

        // Simular baneo concurrente durante la ventana TOCTOU previa a `peer_senders.lock().await`
        lock_unpoison(&peer_book).ban(remote_addr, "test ban".into());
        assert!(lock_unpoison(&peer_book).is_banned(&remote_addr));

        let (crit_tx, _crit_rx) = mpsc::channel(4);
        let (norm_tx, _norm_rx) = mpsc::channel(4);
        let (bulk_tx, _bulk_rx) = mpsc::channel(4);
        let outbound_tx = PeerTxChannels {
            critical: crit_tx,
            normal: norm_tx,
            bulk: bulk_tx,
            queued_bytes: Arc::new(AtomicUsize::new(0)),
        };

        let res = NetworkServer::register_peer_sender(
            &peer_senders,
            &peer_book,
            remote_addr,
            outbound_tx,
            16,
        )
        .await;

        assert!(
            matches!(res, Err((NetworkError::HandshakeFailed(_), true))),
            "Se esperaba rechazo con is_duplicate=true tras baneo concurrente, obtenido: {res:?}"
        );
        assert!(
            !peer_senders.lock().await.contains_key(&remote_addr),
            "El canal de envío no debe quedar registrado para un peer baneado"
        );
        assert!(
            lock_unpoison(&peer_book).is_banned(&remote_addr),
            "El estado Banned debe permanecer intacto"
        );
    }

    /// AUD10-A01: Procesar `NetworkMessage::PeersList` debe emitir `NetworkEvent::PeersDiscovered`,
    /// pero NO insertar endpoints en `peer_book.known_endpoints` antes del handshake /
    /// `NetworkCommand::RegisterKnownEndpoint`.
    #[tokio::test]
    async fn test_aud10_a01_peers_list_does_not_poison_known_endpoints() {
        let from_addr: SocketAddr = "198.51.100.77:9001".parse().unwrap();
        let peer_book = Arc::new(std::sync::Mutex::new(PeerBook::new()));
        let gossip_engine = Arc::new(std::sync::Mutex::new(GossipEngine::new()));
        let peer_senders: Arc<tokio::sync::Mutex<HashMap<SocketAddr, PeerTxChannels>>> =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let (crit_tx, _crit_rx) = mpsc::channel(4);
        let (norm_tx, _norm_rx) = mpsc::channel(4);
        let (bulk_tx, _bulk_rx) = mpsc::channel(4);
        let outbound_tx = PeerTxChannels {
            critical: crit_tx,
            normal: norm_tx,
            bulk: bulk_tx,
            queued_bytes: Arc::new(AtomicUsize::new(0)),
        };
        let weak_tx = outbound_tx.downgrade();
        let mut should_disconnect = false;

        let pex_ep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9001".to_string();
        NetworkServer::process_peer_message(
            NetworkMessage::PeersList {
                peers: vec![pex_ep.clone()],
            },
            from_addr,
            &peer_book,
            &gossip_engine,
            &peer_senders,
            &event_tx,
            &weak_tx,
            false,
            &[],
            None,
            &mut should_disconnect,
        )
        .await;

        assert!(!should_disconnect);
        let ev = event_rx
            .try_recv()
            .expect("PeersList válido debe emitir PeersDiscovered");
        match ev {
            NetworkEvent::PeersDiscovered { peers, from } => {
                assert_eq!(from, from_addr);
                assert_eq!(peers, vec![pex_ep]);
            }
            other => panic!("Se esperaba PeersDiscovered, se obtuvo: {other:?}"),
        }
        assert!(
            lock_unpoison(&peer_book).known_endpoints(32).is_empty(),
            "PeersList no debe insertar endpoints en peer_book.known_endpoints antes del handshake"
        );
    }

    /// AUD10-A02: Los 16 permisos de `outbound_dial_semaphore` se liberan al finalizar
    /// `PeerConnector::connect_with_transport`, permitiendo mantener >16 sesiones salientes activas.
    #[tokio::test]
    async fn test_aud10_a02_outbound_dial_semaphore_released_after_connect() {
        let genesis_hash = rots_crypto_hash::hash512(b"AUD10_A02_SEM_TEST");
        let num_targets = 18usize;

        let mut target_addrs = Vec::with_capacity(num_targets);
        let mut target_tasks = Vec::with_capacity(num_targets);
        for _ in 0..num_targets {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            drop(l);

            let cfg = NetworkConfig {
                listen_addr: addr,
                genesis_hash,
                initial_height: rots_types::BlockHeight::GENESIS,
                ping_interval_secs: 30,
                max_peers: 8,
                tor_only: false,
                require_peer_auth: false,
                allowed_committee_ids: Vec::new(),
                ..Default::default()
            };
            let (srv, _h, _rx) = NetworkServer::new(cfg, 32);
            target_addrs.push(addr);
            target_tasks.push(tokio::spawn(async move {
                let _ = srv.run().await;
            }));
        }

        let dial_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dial_addr = dial_l.local_addr().unwrap();
        drop(dial_l);

        let dial_cfg = NetworkConfig {
            listen_addr: dial_addr,
            genesis_hash,
            initial_height: rots_types::BlockHeight::GENESIS,
            ping_interval_secs: 30,
            max_peers: 32,
            tor_only: false,
            require_peer_auth: false,
            allowed_committee_ids: Vec::new(),
            ..Default::default()
        };
        let (dial_srv, dial_handle, mut dial_rx) = NetworkServer::new(dial_cfg, 128);
        let dial_task = tokio::spawn(async move {
            let _ = dial_srv.run().await;
        });

        tokio::time::sleep(Duration::from_millis(120)).await;

        // Paso 1: establecer 16 sesiones salientes activas (saturando los 16 slots de marcación en vuelo)
        for addr in &target_addrs[..16] {
            dial_handle
                .connect_endpoint(addr.to_string())
                .await
                .expect("Envío de ConnectEndpoint (lote inicial 16)");
        }

        let mut connected = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while connected < 16 && tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_secs(2), dial_rx.recv()).await {
                Ok(Some(NetworkEvent::PeerConnected { .. })) => connected += 1,
                Ok(Some(_)) => {}
                _ => break,
            }
        }
        assert_eq!(connected, 16, "Deben establecerse las 16 sesiones salientes iniciales");

        // Paso 2: con las 16 sesiones salientes aún activas, marcar 2 endpoints adicionales;
        // los permisos de outbound_dial_semaphore deben haberse liberado tras finalizar el dial.
        for addr in &target_addrs[16..] {
            dial_handle
                .connect_endpoint(addr.to_string())
                .await
                .expect("Envío de ConnectEndpoint (adicionales >16)");
        }

        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(10);
        while connected < num_targets && tokio::time::Instant::now() < deadline2 {
            match tokio::time::timeout(Duration::from_secs(2), dial_rx.recv()).await {
                Ok(Some(NetworkEvent::PeerConnected { .. })) => connected += 1,
                Ok(Some(_)) => {}
                _ => break,
            }
        }

        assert_eq!(
            connected, num_targets,
            "Se esperaban {num_targets} sesiones salientes activas simultáneas (>16); conectadas: {connected}"
        );

        dial_task.abort();
        for t in target_tasks {
            t.abort();
        }
    }

    #[tokio::test]
    async fn test_aud14_m06_register_known_endpoint_respects_tor_only_and_i2p_only() {
        let genesis_hash = rots_crypto_hash::hash512(b"aud14_m06_genesis");
        let l_tor = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tor_addr = l_tor.local_addr().unwrap();
        drop(l_tor);

        let tor_cfg = NetworkConfig {
            listen_addr: tor_addr,
            genesis_hash,
            tor_only: true,
            require_peer_auth: false,
            ..Default::default()
        };
        let (tor_srv, tor_handle, _tor_rx) = NetworkServer::new(tor_cfg, 16);
        let tor_book = Arc::clone(&tor_srv.peer_book);
        let tor_task = tokio::spawn(async move {
            let _ = tor_srv.run().await;
        });

        let onion_ep = format!("{}.onion:9001", "a".repeat(56));
        let i2p_ep = format!("{}.b32.i2p:9001", "b".repeat(52));
        let clearnet_ep = "8.8.8.8:9001".to_string();

        tor_handle.register_known_endpoint(clearnet_ep.clone()).await.unwrap();
        tor_handle.register_known_endpoint(i2p_ep.clone()).await.unwrap();
        tor_handle.register_known_endpoint("127.0.0.1:9001".to_string()).await.unwrap();
        tor_handle.register_known_endpoint(onion_ep.clone()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let tor_eps = lock_unpoison(&tor_book).known_endpoints(10);
        assert_eq!(tor_eps, vec![onion_ep.clone()]);
        tor_task.abort();

        let l_i2p = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let i2p_addr = l_i2p.local_addr().unwrap();
        drop(l_i2p);

        let i2p_cfg = NetworkConfig {
            listen_addr: i2p_addr,
            genesis_hash,
            i2p_only: true,
            require_peer_auth: false,
            ..Default::default()
        };
        let (i2p_srv, i2p_handle, _i2p_rx) = NetworkServer::new(i2p_cfg, 16);
        let i2p_book = Arc::clone(&i2p_srv.peer_book);
        let i2p_task = tokio::spawn(async move {
            let _ = i2p_srv.run().await;
        });

        i2p_handle.register_known_endpoint(clearnet_ep).await.unwrap();
        i2p_handle.register_known_endpoint(onion_ep).await.unwrap();
        i2p_handle.register_known_endpoint(i2p_ep.clone()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let i2p_eps = lock_unpoison(&i2p_book).known_endpoints(10);
        assert_eq!(i2p_eps, vec![i2p_ep]);
        i2p_task.abort();
    }

    #[test]
    fn test_aud15_b02_canonical_dial_key() {
        assert_eq!(canonical_dial_key("1.2.3.4:9001"), "1.2.3.4:9001");
        assert_eq!(canonical_dial_key("[::ffff:1.2.3.4]:9001"), "1.2.3.4:9001");
        assert_eq!(canonical_dial_key("  1.2.3.4:9001  "), "1.2.3.4:9001");
        let lower_onion = format!("{}.onion:9001", "a".repeat(56));
        let upper_onion = format!("  {}.ONION:9001  ", "A".repeat(56));
        assert_eq!(canonical_dial_key(&upper_onion), lower_onion);
        assert_eq!(canonical_dial_key(&lower_onion), lower_onion);
    }

    #[test]
    fn test_aud16_a03_block_txs_response_is_bulk_priority() {
        let msg = NetworkMessage::BlockTxsResponse {
            block_hash: Hash512::ZERO,
            transactions: Vec::new(),
        };
        assert_eq!(msg.priority(), MessagePriority::Bulk);
    }

    #[test]
    fn test_aud16_m01_handshake_ack_rejects_msg_len_over_1024() {
        let mut payload = Vec::with_capacity(1 + 4 + 1025);
        payload.push(0u8); // success = false
        payload.extend_from_slice(&(1025u32).to_le_bytes());
        payload.resize(1 + 4 + 1025, b'A');
        let res = crate::message::codec::MessageCodec::decode(
            crate::message::types::MessageType::HandshakeAck,
            &payload,
        );
        assert!(
            res.is_err(),
            "AUD16-M01: HandshakeAck con msg_len > 1024 debe ser rechazado"
        );
    }

    #[tokio::test]
    async fn test_aud16_m01_recv_message_with_limit_rejects_oversized_handshake() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (stream, peer_addr) = listener.accept().await.unwrap();
            let mut conn = FramedConnection::new(stream, peer_addr);
            conn.recv_message_with_limit(4096).await
        });

        let client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut client_conn = FramedConnection::new(client_stream, addr);
        let oversized_frame = NetworkFrame::new(
            crate::message::types::MessageType::Handshake as u8,
            vec![0x42u8; 5000],
        )
        .unwrap();
        client_conn.send_frame(&oversized_frame).await.unwrap();
        drop(client_conn);

        let res = server_task.await.unwrap();
        assert!(
            matches!(res, Err(NetworkError::FrameTooLarge { .. })),
            "AUD16-M01: recv_message_with_limit(4096) debe rechazar Handshake > 4096 B, obtenido: {res:?}"
        );
    }

    #[test]
    fn test_aud16_a03_peer_tx_channels_budget_never_blocks_critical() {
        let (crit_tx, mut crit_rx) = mpsc::channel::<QueuedFrame>(4);
        let (norm_tx, norm_rx) = mpsc::channel::<QueuedFrame>(4);
        let (bulk_tx, bulk_rx) = mpsc::channel::<QueuedFrame>(4);
        let counter = Arc::new(AtomicUsize::new(MAX_PEER_QUEUED_BYTES));
        let channels = PeerTxChannels {
            critical: crit_tx,
            normal: norm_tx,
            bulk: bulk_tx,
            queued_bytes: Arc::clone(&counter),
        };

        // Con presupuesto agotado (24 MiB), Normal y Bulk deben ser descartados
        assert_eq!(
            channels.try_send_prioritized(NetworkMessage::GetPeers),
            PeerSendOutcome::DroppedCongested
        );
        assert_eq!(
            channels.try_send_prioritized(NetworkMessage::BlockTxsResponse {
                block_hash: Hash512::ZERO,
                transactions: Vec::new(),
            }),
            PeerSendOutcome::DroppedCongested
        );
        assert_eq!(counter.load(Ordering::Acquire), MAX_PEER_QUEUED_BYTES);

        // Critical NO debe ser bloqueado por el presupuesto de Normal/Bulk
        assert_eq!(
            channels.try_send_prioritized(NetworkMessage::Ping { nonce: 77 }),
            PeerSendOutcome::Sent
        );
        let crit_msg = crit_rx.try_recv().unwrap();
        assert!(matches!(crit_msg.message(), NetworkMessage::Ping { nonce: 77 }));

        // Verificar contabilidad RAII al liberar el presupuesto y descartar la cola
        counter.store(0, Ordering::Release);
        let res = channels.try_send_prioritized(NetworkMessage::BlockTxsResponse {
            block_hash: Hash512::ZERO,
            transactions: Vec::new(),
        });
        assert_eq!(res, PeerSendOutcome::Sent);
        assert!(counter.load(Ordering::Acquire) > 0);
        drop(norm_rx);
        drop(bulk_rx);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }
}
