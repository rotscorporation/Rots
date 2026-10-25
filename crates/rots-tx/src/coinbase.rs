//! Generación de transacciones Coinbase para emisión y recompensas de bloque.

use rots_crypto_hash::Hash512;
use rots_types::{Amount, BlockHeight};

use crate::error::TxError;
use crate::input::TxInput;
use crate::output::TxOutput;
use crate::transaction::Transaction;

/// Constructor especializado para transacciones de recompensa Coinbase.
pub struct CoinbaseBuilder;

impl CoinbaseBuilder {
    /// Construye una transacción Coinbase válida para una altura dada.
    pub fn build(
        height: BlockHeight,
        reward_plus_fees: Amount,
        miner_pubkey_hash: Hash512,
        extra_nonce: &[u8],
    ) -> Result<Transaction, TxError> {
        let mut nonce_data = Vec::with_capacity(8 + extra_nonce.len());
        nonce_data.extend_from_slice(&height.as_u64().to_le_bytes());
        nonce_data.extend_from_slice(extra_nonce);

        let input = TxInput::new_coinbase(&nonce_data);
        let output = TxOutput::new(reward_plus_fees, miner_pubkey_hash);

        Transaction::new_coinbase(
            Transaction::CURRENT_VERSION,
            input,
            vec![output],
            height,
        )
    }
}
