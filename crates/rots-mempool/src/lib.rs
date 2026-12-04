//! Crate rots-mempool: Mempool en memoria y protocolo de listas de inclusión forzada (crLists) anti-censura.

pub mod config;
pub mod entry;
pub mod error;
pub mod inclusion_list;
pub mod pool;

pub use config::{
    MempoolConfig, DEFAULT_MAX_BLOCK_WEIGHT_BYTES, DEFAULT_TARGET_BLOCK_WEIGHT_BYTES,
    DEFAULT_TX_TTL_SECONDS,
};
pub use entry::{EncryptedMempoolEntry, EncryptedTxPayload, MempoolEntry, OutpointOwnershipProof, DOMAIN_BLIND_TX};
pub use error::MempoolError;
pub use inclusion_list::{
    InclusionList, InclusionListGenerator, InclusionListValidator, SignedInclusionList,
    DOMAIN_SIGNED_CRLIST,
};
pub use pool::Mempool;
