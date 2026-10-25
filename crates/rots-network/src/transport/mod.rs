//! Módulo de transporte TCP y conexión enmarcada.

pub mod connection;
pub mod connector;

pub use connection::FramedConnection;
pub use connector::PeerConnector;
