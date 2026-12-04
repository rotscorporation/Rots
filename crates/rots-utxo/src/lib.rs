//! Crate rots-utxo: Conjunto UTXO, verificación de firmas PQC, prevención de doble gasto y aplicación atómica de bloques.

pub mod account_state;
pub mod block_applicator;
pub mod entry;
pub mod error;
pub mod nullifier_set;
pub mod overlay;
pub mod set;
pub mod verifier;

pub use account_state::{AccountEntry, AccountLedgerState, DOMAIN_ACCOUNT_STATE_ROOT};
pub use block_applicator::BlockApplicator;
pub use entry::UtxoEntry;
pub use error::UtxoError;
pub use nullifier_set::{NullifierSet, DOMAIN_NULLIFIER_SET_ROOT};
pub use overlay::UtxoOverlay;
pub use set::UtxoSet;
pub use verifier::TxVerifier;
