//! Módulo de enmarcado y delimitación de mensajes de red binarios.

pub mod frame;

pub use frame::{
    NetworkFrame, DOMAIN_NETWORK_FRAME, FRAME_HEADER_SIZE, MAX_FRAME_PAYLOAD_SIZE, NETWORK_MAGIC,
};
