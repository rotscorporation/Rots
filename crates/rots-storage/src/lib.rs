//! Crate rots-storage: Motor de persistencia atómica en disco para bloques, certificados QC y estado UTXO.

pub mod atomic_file;
pub mod block_store;
pub mod codec;
pub mod database;
pub mod error;
pub mod meta_store;
pub mod qc_store;
pub mod safety_store;
pub mod utxo_store;

pub use atomic_file::AtomicFile;
pub use block_store::BlockStore;
pub use codec::StorageCodec;
pub use database::Database;
pub use error::StorageError;
pub use meta_store::{ChainMetadata, MetaStore};
pub use qc_store::QcStore;
pub use safety_store::{SafetyState, SafetyStore};
pub use utxo_store::UtxoStore;
