//! Servidor central del nodo P2P que orquesta conexiones entrantes, salientes y enrutamiento de gossip.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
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
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:8333".parse().unwrap(),
            genesis_hash: Hash512::ZERO,
            initial_height: BlockHeight::GENESIS,
            ping_interval_secs: 15,
            max_peers: DEFAULT_MAX_PEERS,
        }
    }
}

/// Servidor central de red P2P de ROTS.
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
        self.peer_book.lock().unwrap().clone()
    }

    /// Ejecuta el bucle principal del servidor de red como tarea asíncrona.
    pub async fn run(mut self) -> Result<(), NetworkError> {
        let listener = TcpListener::bind(self.config.listen_addr).await?;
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

        tokio::spawn(async move {
            while let Ok((stream, remote_addr)) = listener.accept().await {
                let is_banned = {
                    peer_book_listener.lock().unwrap().is_banned(&remote_addr)
                };
                if is_banned {
                    continue;
                }

                // Verificar límite máximo de peers conectados simultáneamente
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

                tokio::spawn(async move {
                    if let Err(e) = Self::handle_inbound_connection(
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
                    )
                    .await
                    {
                        // Error de conexión o cierre ordenado
                        let _ = e;
                    }
                });
            }
        });

        // Bucle de despacho de comandos recibidos del nodo
        while let Some(command) = self.command_rx.recv().await {
            match command {
                NetworkCommand::BroadcastTx(tx) => {
                    let msg = NetworkMessage::GossipTx { tx };
                    self.gossip_engine.lock().unwrap().register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastBlock(block) => {
                    let msg = NetworkMessage::GossipBlock { block };
                    self.gossip_engine.lock().unwrap().register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastVote(vote) => {
                    let msg = NetworkMessage::GossipVote { vote };
                    self.gossip_engine.lock().unwrap().register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastQc(qc) => {
                    let msg = NetworkMessage::GossipQc { qc };
                    self.gossip_engine.lock().unwrap().register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::BroadcastCrList(cr_list) => {
                    let msg = NetworkMessage::GossipCrList { cr_list };
                    self.gossip_engine.lock().unwrap().register_outbound(&msg);
                    self.broadcast_message(&msg, None).await;
                }
                NetworkCommand::SendDirect { to, message } => {
                    let senders = self.peer_senders.lock().await;
                    if let Some(sender) = senders.get(&to) {
                        let _ = sender.send(message).await;
                    }
                }
                NetworkCommand::ConnectPeer { addr } => {
                    let p_book = Arc::clone(&self.peer_book);
                    let g_engine = Arc::clone(&self.gossip_engine);
                    let p_senders = Arc::clone(&self.peer_senders);
                    let ev_tx = self.event_tx.clone();
                    let height_arc = Arc::clone(&self.best_height);
                    let gen_hash = self.config.genesis_hash;
                    let l_port = actual_addr.port();
                    let max_peers = self.config.max_peers;

                    tokio::spawn(async move {
                        let is_banned = p_book.lock().unwrap().is_banned(&addr);
                        if !is_banned {
                            let current_peers = p_senders.lock().await.len();
                            if current_peers >= max_peers {
                                return;
                            }

                            if let Ok(stream) = TcpStream::connect(addr).await {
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

                    tokio::spawn(async move {
                        let current_peers = p_senders.lock().await.len();
                        if current_peers >= max_peers {
                            return;
                        }

                        match PeerConnector::connect(&endpoint).await {
                            Ok((stream, peer_addr)) => {
                                let is_banned = p_book.lock().unwrap().is_banned(&peer_addr);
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
                    let mut senders = self.peer_senders.lock().await;
                    senders.remove(&addr);
                    self.peer_book.lock().unwrap().mark_disconnected(&addr);
                    let _ = self.event_tx.send(NetworkEvent::PeerDisconnected { addr }).await;
                }
                NetworkCommand::BanPeer { addr, reason } => {
                    let mut senders = self.peer_senders.lock().await;
                    senders.remove(&addr);
                    self.peer_book.lock().unwrap().ban(addr, reason);
                    let _ = self.event_tx.send(NetworkEvent::PeerDisconnected { addr }).await;
                }
            }
        }

        Ok(())
    }

    /// Transmite un mensaje a todos los peers conectados excepto al excluido si se especifica.
    async fn broadcast_message(&self, msg: &NetworkMessage, exclude: Option<SocketAddr>) {
        let senders = self.peer_senders.lock().await;
        for (addr, sender) in senders.iter() {
            if Some(*addr) != exclude {
                let _ = sender.send(msg.clone()).await;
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
    ) -> Result<(), NetworkError> {
        // 1. Recibir Handshake del cliente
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

        // Validar compatibilidad de versión y de cadena Génesis
        if peer_genesis != expected_genesis {
            let _ = conn
                .send_message(&NetworkMessage::HandshakeAck {
                    success: false,
                    message: "Hash de Génesis incompatible".into(),
                })
                .await;
            return Err(NetworkError::HandshakeFailed("Génesis incompatible".into()));
        }

        // 2. Responder con Handshake propio y HandshakeAck exitoso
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

        // 3. Recibir HandshakeAck del cliente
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

        // 4. Registrar peer como activo
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        peer_book.lock().unwrap().mark_active(
            remote_addr,
            peer_listen_port,
            peer_best_height,
            now,
        );

        let _ = event_tx
            .send(NetworkEvent::PeerConnected {
                addr: remote_addr,
                best_height: peer_best_height,
            })
            .await;

        // 5. Iniciar canales de despacho
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<NetworkMessage>(100);
        {
            let mut senders = peer_senders.lock().await;
            if senders.len() >= max_peers {
                return Err(NetworkError::MaxPeersReached);
            }
            senders.insert(remote_addr, outbound_tx);
        }

        // 6. Bucle de comunicación bidireccional
        let loop_err: NetworkError = loop {
            tokio::select! {
                inbound_result = conn.recv_message() => {
                    match inbound_result {
                        Ok(msg) => {
                            Self::process_peer_message(
                                msg,
                                remote_addr,
                                &peer_book,
                                &gossip_engine,
                                &peer_senders,
                                &event_tx,
                                &mut conn,
                            ).await;
                        }
                        Err(e) => {
                            break e;
                        }
                    }
                }
                Some(outbound_msg) = outbound_rx.recv() => {
                    if let Err(e) = conn.send_message(&outbound_msg).await {
                        break e;
                    }
                }
            }
        };

        // Limpieza tras desconexión
        {
            peer_senders.lock().await.remove(&remote_addr);
        }
        peer_book.lock().unwrap().mark_disconnected(&remote_addr);
        let _ = event_tx
            .send(NetworkEvent::PeerDisconnected { addr: remote_addr })
            .await;

        Err(loop_err)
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
    ) -> Result<(), NetworkError> {
        // 1. Enviar Handshake al peer remoto
        let local_height = BlockHeight::new(best_height.load(Ordering::Acquire));
        conn.send_message(&NetworkMessage::Handshake {
            version: NETWORK_PROTOCOL_VERSION,
            listen_port,
            genesis_hash: expected_genesis,
            best_height: local_height,
        })
        .await?;

        // 2. Recibir Handshake del peer remoto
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

        // 3. Recibir HandshakeAck del peer remoto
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

        // 4. Enviar HandshakeAck de confirmación
        conn.send_message(&NetworkMessage::HandshakeAck {
            success: true,
            message: "Conexión saliente confirmada".into(),
        })
        .await?;

        // 5. Registrar peer y canal
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        peer_book.lock().unwrap().mark_active(
            remote_addr,
            peer_listen_port,
            peer_best_height,
            now,
        );

        let _ = event_tx
            .send(NetworkEvent::PeerConnected {
                addr: remote_addr,
                best_height: peer_best_height,
            })
            .await;

        let (outbound_tx, mut outbound_rx) = mpsc::channel::<NetworkMessage>(100);
        {
            let mut senders = peer_senders.lock().await;
            if senders.len() >= max_peers {
                return Err(NetworkError::MaxPeersReached);
            }
            senders.insert(remote_addr, outbound_tx);
        }

        let loop_err: NetworkError = loop {
            tokio::select! {
                inbound_result = conn.recv_message() => {
                    match inbound_result {
                        Ok(msg) => {
                            Self::process_peer_message(
                                msg,
                                remote_addr,
                                &peer_book,
                                &gossip_engine,
                                &peer_senders,
                                &event_tx,
                                &mut conn,
                            ).await;
                        }
                        Err(e) => {
                            break e;
                        }
                    }
                }
                Some(outbound_msg) = outbound_rx.recv() => {
                    if let Err(e) = conn.send_message(&outbound_msg).await {
                        break e;
                    }
                }
            }
        };

        {
            peer_senders.lock().await.remove(&remote_addr);
        }
        peer_book.lock().unwrap().mark_disconnected(&remote_addr);
        let _ = event_tx
            .send(NetworkEvent::PeerDisconnected { addr: remote_addr })
            .await;

        Err(loop_err)
    }

    /// Procesa un mensaje recibido desde un peer, retransmitiendo por gossip si es nuevo.
    async fn process_peer_message(
        msg: NetworkMessage,
        from_addr: SocketAddr,
        peer_book: &Arc<std::sync::Mutex<PeerBook>>,
        gossip_engine: &Arc<std::sync::Mutex<GossipEngine>>,
        peer_senders: &Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<NetworkMessage>>>>,
        event_tx: &mpsc::Sender<NetworkEvent>,
        conn: &mut FramedConnection,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        peer_book.lock().unwrap().update_last_seen(&from_addr, now);

        match msg {
            NetworkMessage::Ping { nonce } => {
                let _ = conn.send_message(&NetworkMessage::Pong { nonce }).await;
            }
            NetworkMessage::Pong { .. } => {
                // Latido recibido correctamente
            }
            NetworkMessage::GossipTx { tx } => {
                let is_new = gossip_engine
                    .lock()
                    .unwrap()
                    .process_inbound(&NetworkMessage::GossipTx { tx: tx.clone() });
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::TxReceived {
                            tx: tx.clone(),
                            from: from_addr,
                        })
                        .await;

                    // Retransmitir a los demás pares (gossip flood)
                    Self::forward_gossip(
                        NetworkMessage::GossipTx { tx },
                        from_addr,
                        peer_senders,
                    )
                    .await;
                }
            }
            NetworkMessage::GossipBlock { block } => {
                let is_new = gossip_engine
                    .lock()
                    .unwrap()
                    .process_inbound(&NetworkMessage::GossipBlock { block: block.clone() });
                if is_new {
                    peer_book
                        .lock()
                        .unwrap()
                        .update_height(&from_addr, block.header.height);

                    let _ = event_tx
                        .send(NetworkEvent::BlockReceived {
                            block: block.clone(),
                            from: from_addr,
                        })
                        .await;

                    Self::forward_gossip(
                        NetworkMessage::GossipBlock { block },
                        from_addr,
                        peer_senders,
                    )
                    .await;
                }
            }
            NetworkMessage::GossipVote { vote } => {
                let is_new = gossip_engine
                    .lock()
                    .unwrap()
                    .process_inbound(&NetworkMessage::GossipVote { vote: vote.clone() });
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::VoteReceived {
                            vote: vote.clone(),
                            from: from_addr,
                        })
                        .await;

                    Self::forward_gossip(
                        NetworkMessage::GossipVote { vote },
                        from_addr,
                        peer_senders,
                    )
                    .await;
                }
            }
            NetworkMessage::GossipQc { qc } => {
                let is_new = gossip_engine
                    .lock()
                    .unwrap()
                    .process_inbound(&NetworkMessage::GossipQc { qc: qc.clone() });
                if is_new {
                    peer_book
                        .lock()
                        .unwrap()
                        .update_height(&from_addr, qc.height);

                    let _ = event_tx
                        .send(NetworkEvent::QcReceived {
                            qc: qc.clone(),
                            from: from_addr,
                        })
                        .await;

                    Self::forward_gossip(
                        NetworkMessage::GossipQc { qc },
                        from_addr,
                        peer_senders,
                    )
                    .await;
                }
            }
            NetworkMessage::GossipCrList { cr_list } => {
                let is_new = gossip_engine
                    .lock()
                    .unwrap()
                    .process_inbound(&NetworkMessage::GossipCrList {
                        cr_list: cr_list.clone(),
                    });
                if is_new {
                    let _ = event_tx
                        .send(NetworkEvent::CrListReceived {
                            cr_list: cr_list.clone(),
                            from: from_addr,
                        })
                        .await;

                    Self::forward_gossip(
                        NetworkMessage::GossipCrList { cr_list },
                        from_addr,
                        peer_senders,
                    )
                    .await;
                }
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
            NetworkMessage::Handshake { .. } | NetworkMessage::HandshakeAck { .. } => {
                // Mensajes de negociación repetidos son ignorados
            }
        }
    }

    /// Retransmite un mensaje de gossip a todos los peers activos excluyendo al emisor original.
    async fn forward_gossip(
        msg: NetworkMessage,
        origin: SocketAddr,
        peer_senders: &Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<NetworkMessage>>>>,
    ) {
        let senders = peer_senders.lock().await;
        for (addr, sender) in senders.iter() {
            if *addr != origin {
                let _ = sender.send(msg.clone()).await;
            }
        }
    }
}
