//! Módulo de gestión y seguimiento de pares de red (peers).

pub mod book;
pub mod state;

pub use book::PeerBook;
pub use state::{PeerInfo, PeerStatus};
