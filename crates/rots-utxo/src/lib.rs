//! Crate rots-utxo: Conjunto UTXO, verificación de firmas PQC, prevención de doble gasto y aplicación atómica de bloques.

pub mod block_applicator;
pub mod entry;
pub mod error;
pub mod overlay;
pub mod set;
pub mod verifier;

pub use block_applicator::BlockApplicator;
pub use entry::UtxoEntry;
pub use error::UtxoError;
pub use overlay::UtxoOverlay;
pub use set::UtxoSet;
pub use verifier::TxVerifier;
