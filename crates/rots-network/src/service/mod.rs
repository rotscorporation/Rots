//! Módulo del servicio de red P2P, despacho de eventos y orquestación.

pub mod events;
pub mod handle;
pub mod server;

pub use events::{NetworkCommand, NetworkEvent};
pub use handle::NetworkHandle;
pub use server::{NetworkConfig, NetworkServer, NETWORK_PROTOCOL_VERSION};
