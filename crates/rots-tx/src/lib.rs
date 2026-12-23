//! Crate rots-tx: Modelo transaccional, outpoints, entradas, salidas y sighash para ROTS.

pub mod coinbase;
pub mod compact;
pub mod error;
pub mod input;
pub mod outpoint;
pub mod output;
pub mod sighash;
pub mod transaction;

pub use coinbase::CoinbaseBuilder;
pub use compact::{CompactBatchTx, CompactInputRef, CompactRecipient};
pub use error::TxError;
pub use input::TxInput;
pub use outpoint::OutPoint;
pub use output::TxOutput;
pub use sighash::{compute_sighash, compute_sighash_for_shard, DOMAIN_TX_SIGHASH, DOMAIN_TX_SIGHASH_SHARD};
pub use transaction::Transaction;
