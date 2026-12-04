//! Crate rots-consensus-types: Tipos fundamentales de consenso BFT para ROTS.

pub mod block;
pub mod error;
pub mod header;
pub mod qc;
pub mod timeout;
pub mod validator;
pub mod view;
pub mod vote;

pub use block::{Block, MAX_BLOCK_WEIGHT_BYTES};
pub use error::ConsensusTypeError;
pub use header::BlockHeader;
pub use qc::QuorumCertificate;
pub use timeout::{TimeoutCertificate, TimeoutVote, DOMAIN_BFT_TIMEOUT};
pub use validator::{ValidatorInfo, ValidatorSet};
pub use view::ViewNumber;
pub use vote::{Vote, DOMAIN_BFT_VOTE};
