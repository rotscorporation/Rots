//! Servidor central del nodo P2P que orquesta conexiones entrantes, salientes y enrutamiento de gossip.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};

use rots_crypto_hash::Hash512;
use rots_types::BlockHeight;

use super::events::{NetworkCommand, NetworkEvent};
use super::handle::NetworkHandle;
use crate::error::NetworkError;
use crate::gossip::GossipEngine;
use crate::message::types::NetworkMessage;
use crate::peer::PeerBook;
use crate::transport::{FramedConnection, PeerConnector};

/// Versión del protocolo de red ROTS.
pub const NETWORK_PROTOCOL_VERSION: u32 = 1;

/// Límite por defecto de peers concurrentes conectados a nivel P2P.
pub const DEFAULT_MAX_PEERS: usize = 50;

/// Máximo de conexiones entrantes simultáneas permitidas desde una misma IP externa (anti-Sybil/Eclipse).
pub const MAX_INBOUND_PER_IP: usize = 4;

fn lock_unpoison<T>(m: &std::sync::Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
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
            require_peer_auth: false,
            allowed_committee_ids: Vec::new(),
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
    peer_senders: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<NetworkMessage>>>>,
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
        let bind_addr = if self.config.tor_only && !self.config.listen_addr.ip().is_loopback() {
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
        let allowed_committee_listener = Arc::clone(&allowed_committee_arc);
        // Reservar al menos 25% de slots para conexiones salientes (anti-Eclipse cuando max_peers >= 4)
        let max_inbound_slots = if max_peers >= 4 {
            max_peers.saturating_sub(max_peers / 4)
        } else {
            max_peers
        };
        let connection_semaphore = Arc::new(tokio::sync::Semaphore::new(max_peers.saturating_mul(2).max(2)));

        tokio::spawn(async move {
            while let Ok((stream, remote_addr)) = listener.accept().await {
                let reject_inbound = {
                    let book = lock_unpoison(&peer_book_listener);
                    if book.is_banned(&remote_addr) {
                        true
                    } else if (!remote_addr.ip().is_loopback() || tor_only_listener)
                        && book.count_active_for_ip(remote_addr.ip())
                            >= if tor_only_listener {
                                max_inbound_slots
                            } else {
                                MAX_INBOUND_PER_IP
                            }
                    {
                        true
                    } else {
                        book.count_inbound_active() >= max_inbound_slots
                    }
                };
                if reject_inbound {
                    continue;
                }

                let permit = match connection_semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => continue,
                };

                let current_peers = peer_senders_listener.lock().await.len();
                if current_peers >= max_peers {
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
                    let _ = Self::handle_inbound_connection(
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
                });
            }
        });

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
                    lock_unpoison(&self.peer_book).add_known_endpoint(endpoint);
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
                        if let Err(mpsc::error::TrySendError::Full(_)) = sender.try_send(message) {
                            // Peer lento con cola saturada: desconectar sin bloquear el servidor
                            let mut senders = self.peer_senders.lock().await;
                            senders.remove(&to);
                        }
                    }
                }
                NetworkCommand::ConnectPeer { addr } => {
                    // Respetar estrictamente `tor_only` también en ConnectPeer (anti-fuga de IP)
                    if self.config.tor_only && !addr.ip().is_loopback() {
                        continue;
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

                    tokio::spawn(async move {
                        let is_banned = lock_unpoison(&p_book).is_banned(&addr);
                        if !is_banned {
                            {
                                let senders = p_senders.lock().await;
                                if senders.contains_key(&addr) || senders.len() >= max_peers {
                                    return;
                                }
                            }

                            if let Ok(Ok(stream)) = tokio::time::timeout(
                                std::time::Duration::from_secs(15),
                                TcpStream::connect(addr),
                            )
                            .await
                            {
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
                NetworkCommand::ConnectEndpoint { endpoint } => {
                    let p_book = Arc::clone(&self.peer_book);
                    let g_engine = Arc::clone(&self.gossip_engine);
                    let p_senders = Arc::clone(&self.peer_senders);
                    let ev_tx = self.event_tx.clone();
                    let height_arc = Arc::clone(&self.best_height);
                    let gen_hash = self.config.genesis_hash;
                    let l_port = actual_addr.port();
                    let max_peers = self.config.max_peers;
                    let ping_secs = self.config.ping_interval_secs;
                    let tor_only = self.config.tor_only;
                    let require_auth = self.config.require_peer_auth;
                    let allowed_comm = Arc::clone(&allowed_committee_arc);

                    tokio::spawn(async move {
                        if let Ok(parsed_addr) = endpoint.parse::<SocketAddr>() {
                            let senders = p_senders.lock().await;
                            if senders.contains_key(&parsed_addr) || senders.len() >= max_peers {
                                return;
                            }
                        } else if let Ok((host, port, true)) = PeerConnector::parse_endpoint(&endpoint) {
                            let virtual_addr = PeerConnector::derive_virtual_addr(&host, port);
                            let senders = p_senders.lock().await;
                            if senders.contains_key(&virtual_addr) || senders.len() >= max_peers {
                                return;
                            }
                        } else {
                            let current_peers = p_senders.lock().await.len();
                            if current_peers >= max_peers {
                                return;
                            }
                        }

                        match PeerConnector::connect_with_policy(&endpoint, tor_only).await {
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
                        let _ = self.event_tx.send(NetworkEvent::PeerDisconnected { addr }).await;
                    }
                }
                NetworkCommand::BanPeer { addr, reason } => {
                    lock_unpoison(&self.peer_book).ban(addr, reason);
                    let removed = {
                        let mut senders = self.peer_senders.lock().await;
                        senders.remove(&addr).is_some()
                    };
                    if removed {
                        let _ = self.event_tx.send(NetworkEvent::PeerDisconnected { addr }).await;
                    }
                }
                NetworkCommand::UpdateLocalHeight(height) => {
                    self.update_local_height(height);
                }
            }
        }

        Ok(())
    }

    /// Transmite un mensaje a todos los peers conectados sin bloqueo (anti-deadlock / anti-HOL).
    /// Cuando `require_peer_auth` está activo, filtra únicamente peers autenticados y deduplica
    /// por `validator_id` para evitar envíos duplicados en conexiones entrantes/salientes simultáneas.
    /// Si la cola de un peer está saturada (`Full`), se expulsa ese peer sin bloquear al resto.
    async fn broadcast_message(&self, msg: &NetworkMessage, exclude: Option<SocketAddr>) {
        // NET-03: Orden canónico de adquisición -> peer_book primero, peer_senders último.
        let auth_filter: Option<HashMap<SocketAddr, Option<Hash512>>> = if self.config.require_peer_auth {
            let book = lock_unpoison(&self.peer_book);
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

        let targets: Vec<(SocketAddr, mpsc::Sender<NetworkMessage>)> = {
            let senders_guard = self.peer_senders.lock().await;
            let mut seen_validators: std::collections::HashSet<Hash512> =
                std::collections::HashSet::new();
            senders_guard
                .iter()
                .filter(|(addr, _)| Some(**addr) != exclude)
                .filter(|(addr, _)| {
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
        let mut congested = Vec::new();
        for (addr, sender) in targets {
            match sender.try_send(msg.clone()) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_))
                | Err(mpsc::error::TrySendError::Closed(_)) => {
                    congested.push(addr);
                }
            }
        }
        if !congested.is_empty() {
            let mut senders_guard = self.peer_senders.lock().await;
            for addr in congested {
                senders_guard.remove(&addr);
            }
        }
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
        peer_senders: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<NetworkMessage>>>>,
        event_tx: mpsc::Sender<NetworkEvent>,
        max_peers: usize,
        ping_interval_secs: u64,
        require_peer_auth: bool,
        allowed_committee_ids: Arc<Vec<Hash512>>,
    ) -> Result<(), NetworkError> {
        conn.perform_pqc_key_exchange_responder().await?;

        let handshake_msg = conn.recv_message().await?;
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

        let ack_msg = conn.recv_message().await?;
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
        peer_senders: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<NetworkMessage>>>>,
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

        let handshake_msg = conn.recv_message().await?;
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

        let ack_msg = conn.recv_message().await?;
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
        peer_senders: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<NetworkMessage>>>>,
        event_tx: mpsc::Sender<NetworkEvent>,
        max_peers: usize,
        ping_interval_secs: u64,
        require_peer_auth: bool,
        allowed_committee_ids: Arc<Vec<Hash512>>,
    ) -> Result<(), NetworkError> {
        let session_transcript = conn.session_transcript();
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<NetworkMessage>(128);
        let weak_outbound_tx = outbound_tx.downgrade();
        {
            let mut senders = peer_senders.lock().await;
            if senders.len() >= max_peers {
                return Err(NetworkError::MaxPeersReached);
            }
            senders.insert(remote_addr, outbound_tx.clone());
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        lock_unpoison(&peer_book).mark_active_with_meta(
            remote_addr,
            peer_listen_port,
            peer_best_height,
            now,
            is_inbound,
            session_transcript,
        );

        // C-NET-01: Emitir desafío criptográfico aleatorio de 32 bytes inmediatamente tras el handshake ML-KEM
        if require_peer_auth {
            use rand_core::{OsRng, RngCore};
            let mut challenge_nonce = [0u8; 32];
            OsRng.fill_bytes(&mut challenge_nonce);
            let nonce_vec = challenge_nonce.to_vec();
            lock_unpoison(&peer_book).set_challenge_nonce(&remote_addr, nonce_vec.clone());
            let _ = outbound_tx.try_send(NetworkMessage::HandshakeChallenge { nonce: nonce_vec });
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

        let is_virtual_onion = match remote_addr.ip() {
            std::net::IpAddr::V4(v4) => v4.octets()[0] == 127 && v4.octets()[1] >= 128 && v4.octets()[1] <= 191,
            std::net::IpAddr::V6(_) => false,
        };
        let read_timeout_secs = if is_virtual_onion {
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

            let err = loop {
                if ping_interval_secs > 0 {
                    tokio::select! {
                        outbound_opt = outbound_rx.recv() => {
                            match outbound_opt {
                                Some(outbound_msg) => {
                                    if let Err(e) = writer.send_message(&outbound_msg).await {
                                        break e;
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
                    match outbound_rx.recv().await {
                        Some(outbound_msg) => {
                            if let Err(e) = writer.send_message(&outbound_msg).await {
                                break e;
                            }
                        }
                        None => break NetworkError::ConnectionClosed,
                    }
                }
            };
            let _ = writer_done_tx.send(err);
        });

        let loop_err: NetworkError = loop {
            tokio::select! {
                inbound_result = reader.recv_message() => {
                    match inbound_result {
                        Ok(msg) => {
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
                            ).await;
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

        lock_unpoison(&peer_book).mark_disconnected(&remote_addr);
        let removed = {
            let mut senders = peer_senders.lock().await;
            let is_same = senders
                .get(&remote_addr)
                .and_then(|s| weak_outbound_tx.upgrade().map(|w| s.same_channel(&w)))
                .unwrap_or(false);
            if is_same {
                senders.remove(&remote_addr);
                true
            } else {
                false
            }
        };
        if removed {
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
        _peer_senders: &Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<NetworkMessage>>>>,
        event_tx: &mpsc::Sender<NetworkEvent>,
        weak_outbound_tx: &mpsc::WeakSender<NetworkMessage>,
        require_peer_auth: bool,
        allowed_committee_ids: &[Hash512],
        session_transcript: Option<Hash512>,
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

        // Si `require_peer_auth` está activo, solo permitir control/handshake hasta que se autentique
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
            return;
        }

        match msg {
            NetworkMessage::Ping { nonce } => {
                if let Some(tx) = weak_outbound_tx.upgrade() {
                    let _ = tx.try_send(NetworkMessage::Pong { nonce });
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

                let is_new = lock_unpoison(gossip_engine)
                    .process_inbound(&NetworkMessage::GossipTx { tx: tx.clone() });
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::TxReceived {
                            tx,
                            from: from_addr,
                        })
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

                let is_new = lock_unpoison(gossip_engine)
                    .process_inbound(&NetworkMessage::GossipBlock {
                        block: block.clone(),
                    });
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::BlockReceived {
                            block,
                            from: from_addr,
                        })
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

                let is_new = lock_unpoison(gossip_engine)
                    .process_inbound(&NetworkMessage::GossipVote { vote: vote.clone() });
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::VoteReceived {
                            vote,
                            from: from_addr,
                        })
                        .await;
                }
            }
            NetworkMessage::GossipQc { qc } => {
                if qc.signatures.is_empty() && !qc.is_genesis() {
                    return;
                }

                let is_new = lock_unpoison(gossip_engine)
                    .process_inbound(&NetworkMessage::GossipQc { qc: qc.clone() });
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::QcReceived {
                            qc,
                            from: from_addr,
                        })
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
                let is_new = lock_unpoison(gossip_engine).process_inbound(
                    &NetworkMessage::GossipSignedCrList {
                        signed_cr_list: signed_cr_list.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::SignedCrListReceived {
                            signed_cr_list,
                            from: from_addr,
                        })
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
                let is_new = lock_unpoison(gossip_engine).process_inbound(
                    &NetworkMessage::GossipEncryptedTx {
                        entry: entry.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::EncryptedTxReceived {
                            entry,
                            from: from_addr,
                        })
                        .await;
                }
            }
            NetworkMessage::GossipDecryptionShare { blind_id, share } => {
                if blind_id.is_zero() || share.participant_id == 0 {
                    return;
                }
                let is_new = lock_unpoison(gossip_engine).process_inbound(
                    &NetworkMessage::GossipDecryptionShare {
                        blind_id,
                        share: share.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::DecryptionShareReceived {
                            blind_id,
                            share,
                            from: from_addr,
                        })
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
                let is_new = lock_unpoison(gossip_engine).process_inbound(
                    &NetworkMessage::GossipCompactBlock {
                        header: header.clone(),
                        coinbase: coinbase.clone(),
                        short_tx_ids: short_tx_ids.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::CompactBlockReceived {
                            header,
                            coinbase,
                            short_tx_ids,
                            from: from_addr,
                        })
                        .await;
                }
            }
            NetworkMessage::GetPeers => {
                let peers = lock_unpoison(peer_book).known_endpoints(32);
                if let Some(tx) = weak_outbound_tx.upgrade() {
                    let _ = tx.try_send(NetworkMessage::PeersList { peers });
                }
            }
            NetworkMessage::PeersList { peers } => {
                {
                    let mut book = lock_unpoison(peer_book);
                    for ep in &peers {
                        book.add_known_endpoint(ep.clone());
                    }
                }
                let _ = event_tx
                    .send(NetworkEvent::PeersDiscovered {
                        peers,
                        from: from_addr,
                    })
                    .await;
            }
            NetworkMessage::GetBlockTxs {
                block_hash,
                missing_indices,
            } => {
                let _ = event_tx
                    .send(NetworkEvent::GetBlockTxsRequested {
                        block_hash,
                        missing_indices,
                        from: from_addr,
                    })
                    .await;
            }
            NetworkMessage::BlockTxsResponse {
                block_hash,
                transactions,
            } => {
                let _ = event_tx
                    .send(NetworkEvent::BlockTxsReceived {
                        block_hash,
                        transactions,
                        from: from_addr,
                    })
                    .await;
            }
            NetworkMessage::GetBlocks { start_height, count } => {
                let _ = event_tx
                    .send(NetworkEvent::GetBlocksRequested {
                        start_height,
                        count,
                        from: from_addr,
                    })
                    .await;
            }
            NetworkMessage::BlocksResponse { blocks } => {
                let _ = event_tx
                    .send(NetworkEvent::BlocksReceived {
                        blocks,
                        from: from_addr,
                    })
                    .await;
            }
            NetworkMessage::Handshake { .. } | NetworkMessage::HandshakeAck { .. } => {}
            NetworkMessage::GossipTimeoutVote { timeout_vote } => {
                if timeout_vote.signature.len() < 64 || timeout_vote.voter_id.is_zero() {
                    return;
                }
                let is_new = lock_unpoison(gossip_engine).process_inbound(
                    &NetworkMessage::GossipTimeoutVote {
                        timeout_vote: timeout_vote.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::TimeoutVoteReceived {
                            timeout_vote,
                            from: from_addr,
                        })
                        .await;
                }
            }
            NetworkMessage::GossipTimeoutCert { timeout_cert } => {
                if timeout_cert.signatures.is_empty() {
                    return;
                }
                let is_new = lock_unpoison(gossip_engine).process_inbound(
                    &NetworkMessage::GossipTimeoutCert {
                        timeout_cert: timeout_cert.clone(),
                    },
                );
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::TimeoutCertReceived {
                            timeout_cert,
                            from: from_addr,
                        })
                        .await;
                }
            }
            NetworkMessage::GetStateSnapshot => {
                let _ = event_tx
                    .send(NetworkEvent::StateSnapshotRequested { from: from_addr })
                    .await;
            }
            NetworkMessage::StateSnapshotResponse {
                height,
                state_root,
                snapshot_bytes,
                header,
                quorum_cert,
            } => {
                let _ = event_tx
                    .send(NetworkEvent::StateSnapshotReceived {
                        height,
                        state_root,
                        snapshot_bytes,
                        header,
                        quorum_cert,
                        from: from_addr,
                    })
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
                if computed_id.as_bytes() == validator_id.as_slice() {
                    // C-NET-01: Verificar membresía del comité si está configurada
                    if !allowed_committee_ids.is_empty()
                        && !allowed_committee_ids.contains(&computed_id)
                    {
                        return;
                    }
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
                            let peer_height = {
                                let mut book = lock_unpoison(peer_book);
                                book.mark_authenticated_with_id(&from_addr, computed_id);
                                book.get_peer(&from_addr)
                                    .map(|p| p.best_height)
                                    .unwrap_or(BlockHeight::GENESIS)
                            };
                            if require_peer_auth {
                                let _ = event_tx
                                    .send(NetworkEvent::PeerConnected {
                                        addr: from_addr,
                                        best_height: peer_height,
                                    })
                                    .await;
                            }
                        }
                    }
                }
            }
        }
    }
}
