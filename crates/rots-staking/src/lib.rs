//! Módulo de Staking dinámico, épocas, penalizaciones y elección de comités para Rots.

pub mod beacon;
pub mod bond;
pub mod election;
pub mod epoch;
pub mod error;
pub mod pool;
pub mod slashing;

pub use beacon::RandomBeacon;
pub use bond::{StakeStatus, ValidatorCandidate, MINIMUM_VALIDATOR_STAKE, UNBONDING_PERIOD_BLOCKS};
pub use election::StakeWeightedElection;
pub use epoch::{EpochNumber, EpochSchedule, DEFAULT_BLOCKS_PER_EPOCH};
pub use error::StakingError;
pub use pool::StakingPool;
pub use slashing::{EquivocationProof, SlashingProcessor};
