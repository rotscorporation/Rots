//! Módulo de definición y codificación de mensajes del protocolo de red ROTS.

pub mod codec;
pub mod types;

pub use codec::MessageCodec;
pub use types::{MessageType, NetworkMessage};
