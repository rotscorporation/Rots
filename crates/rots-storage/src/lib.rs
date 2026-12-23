//! Crate rots-storage: Motor de persistencia atómica en disco para bloques, certificados QC y estado UTXO.

pub mod account_store;
pub mod atomic_file;
pub mod block_store;
pub mod codec;
pub mod database;
pub mod error;
pub mod meta_store;
pub mod neo_genesis;
pub mod pruner;
pub mod qc_store;
pub mod safety_store;
pub mod staking_store;
pub mod utxo_store;

pub use account_store::{AccountEntry, AccountStore, ACCOUNT_SNAPSHOT_MAGIC_V1, DOMAIN_ACCOUNT_STATE_ROOT};
pub use atomic_file::AtomicFile;
pub use block_store::BlockStore;
pub use codec::StorageCodec;
pub use database::{CommitManifest, Database, COMMIT_MANIFEST_MAGIC};
pub use error::StorageError;
pub use meta_store::{ChainMetadata, MetaStore};
pub use neo_genesis::{NeoGenesisCheckpoint, NEO_GENESIS_MAGIC_V1, NEO_GENESIS_MAGIC_V2};
pub use pruner::{
    BLOCKS_PER_DAY, BLOCK_TIME_SECS, PruneReport, PruningPolicy, RETENTION_BLOCKS_31_DAYS,
    RETENTION_DAYS_DEFAULT,
};
pub use qc_store::QcStore;
pub use safety_store::{SafetyState, SafetyStore};
pub use staking_store::{StakingStore, STAKING_SNAPSHOT_MAGIC_V1};
pub use utxo_store::UtxoStore;
