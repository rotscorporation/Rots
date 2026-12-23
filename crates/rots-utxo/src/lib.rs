//! Crate rots-utxo: Conjunto UTXO, verificación de firmas PQC, prevención de doble gasto y aplicación atómica de bloques.

pub mod account_index;
pub mod account_state;
pub mod block_applicator;
pub mod entry;
pub mod error;
pub mod nullifier_set;
pub mod overlay;
pub mod set;
pub mod shard_partition;
pub mod verifier;

pub use account_index::{
    AccountId, AccountIndexEntry, AccountIndexRegistry, UtxoId, DOMAIN_ACCOUNT_INDEX_ROOT,
};
pub use account_state::{AccountEntry, AccountLedgerState, DOMAIN_ACCOUNT_STATE_ROOT};
pub use block_applicator::{BlockApplicator, INCOMING_RECEIPT_TX_IDX};
pub use entry::UtxoEntry;
pub use error::UtxoError;
pub use nullifier_set::{NullifierSet, DOMAIN_NULLIFIER_SET_ROOT};
pub use overlay::UtxoOverlay;
pub use set::{
    ConfidentialInputSnapshot, TxVerifySnapshot, UtxoSet, DOMAIN_CONSUMED_RECEIPTS_ROOT,
};
pub use rots_consensus_types::ShardId;
pub use shard_partition::{
    resplit_utxo_sets, shard_of_address, split_utxo_set, validate_tx_inputs_for_shard,
};
pub use verifier::TxVerifier;
