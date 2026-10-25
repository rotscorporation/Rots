//! Crate rots-consensus-types: Tipos fundamentales de consenso BFT para ROTS.

pub mod block;
pub mod error;
pub mod header;
pub mod qc;
pub mod validator;
pub mod view;
pub mod vote;

pub use block::Block;
pub use error::ConsensusTypeError;
pub use header::BlockHeader;
pub use qc::QuorumCertificate;
pub use validator::{ValidatorInfo, ValidatorSet};
pub use view::ViewNumber;
pub use vote::{Vote, DOMAIN_BFT_VOTE};
