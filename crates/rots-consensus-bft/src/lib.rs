//! Crate rots-consensus-bft: Motor de consenso BFT asíncrono, SafeNode y finalidad para ROTS.

pub mod engine;
pub mod error;
pub mod light_client;
pub mod pacemaker;
pub mod safety;
pub mod state;

pub use engine::BftEngine;
pub use error::BftError;
pub use light_client::LightClient;
pub use pacemaker::Pacemaker;
pub use safety::SafetyRules;
pub use state::{ConsensusState, DEFAULT_COMMITTED_BLOCKS_WINDOW, DEFAULT_PRUNING_WINDOW_VIEWS};
