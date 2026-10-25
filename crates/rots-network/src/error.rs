//! Definición de errores del subsistema de red P2P de ROTS.

use std::fmt;

/// Errores que pueden ocurrir durante la comunicación de red P2P.
#[derive(Debug)]
pub enum NetworkError {
    /// Error de entrada/salida (I/O).
    Io(std::io::Error),
    /// Bytes mágicos inválidos en la cabecera del marco de red.
    InvalidMagic([u8; 4]),
    /// La suma de comprobación BLAKE3-512 del marco no coincide con los datos recibidos.
    CorruptedChecksum,
    /// El tamaño del marco excede el límite máximo permitido por seguridad.
    FrameTooLarge { size: usize, max: usize },
    /// Tipo de mensaje no reconocido o no soportado.
    UnknownMessageType(u8),
    /// Error de serialización o deserialización binaria de la carga útil.
    Serialization(String),
    /// El peer está baneado en el libro de peers por comportamiento malicioso.
    PeerBanned(String),
    /// Fallo durante el proceso de apretón de manos (handshake).
    HandshakeFailed(String),
    /// Conexión cerrada inesperadamente por el peer remoto.
    ConnectionClosed,
    /// Tiempo de espera agotado al recibir o enviar un mensaje.
    Timeout,
    /// El canal interno de comunicación asíncrona se encuentra cerrado.
    ChannelClosed,
    /// El peer solicitado no existe o no está conectado.
    PeerNotFound(String),
    /// Se ha alcanzado el límite máximo de conexiones peer simultáneas activas.
    MaxPeersReached,
    /// Fallo al conectar con el peer remoto (TCP, DNS o circuito Tor SOCKS5).
    ConnectionFailed(String),
    /// Dirección de red o endpoint inválido.
    InvalidAddress(String),
}

impl std::error::Error for NetworkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "Error de E/S en red P2P: {}", e),
            Self::InvalidMagic(m) => write!(f, "Bytes mágicos de red inválidos: {:?}", m),
            Self::CorruptedChecksum => write!(f, "Suma de comprobación BLAKE3-512 corrupta o no coincidente"),
            Self::FrameTooLarge { size, max } => {
                write!(f, "Tamaño de marco de red excedido: {} bytes (máximo permitido: {})", size, max)
            }
            Self::UnknownMessageType(t) => write!(f, "Tipo de mensaje desconocido: 0x{:02X}", t),
            Self::Serialization(e) => write!(f, "Error de serialización de red: {}", e),
            Self::PeerBanned(reason) => write!(f, "Peer baneado: {}", reason),
            Self::HandshakeFailed(reason) => write!(f, "Fallo de handshake P2P: {}", reason),
            Self::ConnectionClosed => write!(f, "Conexión de red cerrada por el peer remoto"),
            Self::Timeout => write!(f, "Tiempo de espera de red agotado"),
            Self::ChannelClosed => write!(f, "Canal interno de comunicación de red cerrado"),
            Self::PeerNotFound(addr) => write!(f, "Peer no encontrado: {}", addr),
            Self::MaxPeersReached => write!(f, "Límite máximo de peers alcanzado"),
            Self::ConnectionFailed(e) => write!(f, "Fallo al conectar con peer: {}", e),
            Self::InvalidAddress(e) => write!(f, "Dirección o endpoint de peer inválido: {}", e),
        }
    }
}

impl From<std::io::Error> for NetworkError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
