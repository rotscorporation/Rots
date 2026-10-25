//! Estado y metadatos de un nodo par (peer) en la red ROTS.

use std::net::SocketAddr;
use rots_types::BlockHeight;

/// Estado de la conexión con un peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerStatus {
    /// Dirección conocida pero aún no conectada.
    Known,
    /// Conexión en proceso de negociación (handshake).
    Connecting,
    /// Handshake completado con éxito y peer activo para intercambio de mensajes.
    Active,
    /// Conexión terminada.
    Disconnected,
    /// Peer baneado temporal o permanentemente por violar el protocolo.
    Banned,
}

/// Metadatos completos de un peer en el libro de direcciones de red.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    /// Dirección de socket del peer remoto.
    pub address: SocketAddr,
    /// Puerto en el que el peer escucha conexiones entrantes.
    pub listen_port: Option<u16>,
    /// Mayor altura de bloque confirmada reportada por el peer.
    pub best_height: BlockHeight,
    /// Timestamp Unix en segundos de la última interacción válida con el peer.
    pub last_seen: u64,
    /// Estado actual de conectividad.
    pub status: PeerStatus,
    /// Razón del ban si se encuentra en estado `Banned`.
    pub ban_reason: Option<String>,
    /// Latencia estimada de ida y vuelta en milisegundos.
    pub latency_ms: u64,
}

impl PeerInfo {
    /// Crea un nuevo registro de peer conocido.
    pub fn new(address: SocketAddr) -> Self {
        Self {
            address,
            listen_port: None,
            best_height: BlockHeight::new(0),
            last_seen: 0,
            status: PeerStatus::Known,
            ban_reason: None,
            latency_ms: 0,
        }
    }
}
