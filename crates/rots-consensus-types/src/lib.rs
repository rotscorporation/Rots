//! Crate rots-consensus-types: Tipos fundamentales de consenso BFT para ROTS.

pub mod block;
pub mod error;
pub mod header;
pub mod qc;
pub mod shard;
pub mod timeout;
pub mod validator;
pub mod view;
pub mod vote;

pub use block::{
    hash_batch_sig_proof, hash_equivocation_pair, Block, MAX_BLOCK_WEIGHT_BYTES,
    MAX_INCOMING_RECEIPTS_PER_BLOCK, MAX_SHARD_ANCHORS_PER_BLOCK,
};
pub use rots_crypto_zk::BatchSignatureProof;
pub use error::ConsensusTypeError;
pub use header::BlockHeader;
pub use qc::QuorumCertificate;
pub use shard::{
    CrossShardReceipt, ProvenCrossShardReceipt, ShardActivity, ShardBlockHeaderBinding,
    ShardControlState, ShardHeaderAnchor, ShardId, ShardPhase, ShardRuntimeMetrics,
    IDLE_OCCUPANCY_THRESHOLD_BPS, K_IDLE_BLOCKS, K_SPLIT_BLOCKS, MAX_ACTIVE_SHARDS,
    MAX_STARK_TXS_PER_BLOCK, MIN_VALIDATORS_PER_SHARD_MAINNET, OCCUPANCY_BPS_SCALE,
    SPLIT_CONGESTION_THRESHOLD_BPS, SPLIT_WARMUP_BLOCKS,
};
pub use timeout::{
    TimeoutCertificate, TimeoutVote, DOMAIN_BFT_TIMEOUT, DOMAIN_BFT_TIMEOUT_SHARD,
};
pub use validator::{ValidatorInfo, ValidatorSet};
pub use view::ViewNumber;
pub use vote::{Vote, DOMAIN_BFT_VOTE, DOMAIN_BFT_VOTE_SHARD};
