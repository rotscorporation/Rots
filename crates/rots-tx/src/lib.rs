//! Crate rots-tx: Modelo transaccional, outpoints, entradas, salidas y sighash para ROTS.

pub mod coinbase;
pub mod error;
pub mod input;
pub mod outpoint;
pub mod output;
pub mod sighash;
pub mod transaction;

pub use coinbase::CoinbaseBuilder;
pub use error::TxError;
pub use input::TxInput;
pub use outpoint::OutPoint;
pub use output::TxOutput;
pub use sighash::compute_sighash;
pub use transaction::Transaction;
