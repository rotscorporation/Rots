//! Crate rots-network: Subsistema de red P2P asíncrono sobre Tokio para el protocolo ROTS.
//!
//! Proporciona:
//! - Enmarcado binario estricto con validación de bytes mágicos y sumas de comprobación BLAKE3-512.
//! - Serialización y deserialización determinista de mensajes de red sin librerías externas opacas.
//! - Conexiones TCP con apretón de manos (handshake) y verificación de Génesis.
//! - Libro de peers (`PeerBook`) con seguimiento de alturas, latencias y listas de exclusión/baneo.
//! - Motor de gossip con deduplicación por caché acotada en memoria (anti-bucles y anti-inundación).
//! - Canal de eventos (`NetworkEvent`) y comandos (`NetworkCommand`) con manejador ligero (`NetworkHandle`).

pub mod codec;
pub mod error;
pub mod gossip;
pub mod message;
pub mod peer;
pub mod service;
pub mod transport;

pub use codec::{
    NetworkFrame, DOMAIN_NETWORK_FRAME, FRAME_HEADER_SIZE, MAX_FRAME_PAYLOAD_SIZE, NETWORK_MAGIC,
};
pub use error::NetworkError;
pub use gossip::{GossipCache, GossipEngine, DEFAULT_GOSSIP_CACHE_CAPACITY};
pub use message::{MessageCodec, MessageType, NetworkMessage};
pub use peer::{PeerBook, PeerInfo, PeerStatus};
pub use service::{
    NetworkCommand, NetworkConfig, NetworkEvent, NetworkHandle, NetworkServer,
    NETWORK_PROTOCOL_VERSION,
};
pub use transport::{
    FramedConnection, I2pSamSession, I2pServiceInfo, OnionServiceInfo, PeerConnector,
    TorControlClient, TransportMode, DEFAULT_I2P_SAM_ADDR, DEFAULT_TOR_CONTROL_PORT,
    TOR_BROWSER_CONTROL_PORT,
};
