//! Aplicador atómico de bloques sobre el estado UTXO.

use rots_monetary::BlockRewardCalculator;
use rots_tx::Transaction;
use rots_types::{Amount, BlockHeight};

use crate::error::UtxoError;
use crate::set::UtxoSet;

/// Validador y aplicador transaccional de bloques con garantía de reversión atómica ante fallos.
pub struct BlockApplicator;

impl BlockApplicator {
    /// Valida y aplica atómicamente un bloque completo de transacciones.
    /// Retorna la suma total de comisiones generadas por el bloque.
    pub fn apply_block(
        utxo_set: &mut UtxoSet,
        coinbase_tx: &Transaction,
        transactions: &[Transaction],
        height: BlockHeight,
        total_blocks: BlockHeight,
    ) -> Result<Amount, UtxoError> {
        Self::apply_block_with_recycling(
            utxo_set,
            coinbase_tx,
            transactions,
            height,
            total_blocks,
            Amount::ZERO,
        )
    }

    /// Valida y aplica atómicamente un bloque completo incorporando la cuota de emisión reciclada.
    pub fn apply_block_with_recycling(
        utxo_set: &mut UtxoSet,
        coinbase_tx: &Transaction,
        transactions: &[Transaction],
        height: BlockHeight,
        total_blocks: BlockHeight,
        recycled_portion: Amount,
    ) -> Result<Amount, UtxoError> {
        // 1. Verificación estructural de la transacción Coinbase
        if !coinbase_tx.is_coinbase() {
            return Err(UtxoError::InvalidBlockCoinbaseRule);
        }

        if coinbase_tx.lock_time != height {
            return Err(UtxoError::InvalidBlockCoinbaseRule);
        }

        // Control atómico con reversión por delta sin clonación completa del conjunto (VULN-09)
        let mut spent_entries: Vec<(rots_tx::OutPoint, crate::entry::UtxoEntry)> = Vec::new();
        let mut added_outpoints: Vec<rots_tx::OutPoint> = Vec::new();
        let mut total_fees = Amount::ZERO;

        // 2. Aplicamos secuencialmente cada transacción regular acumulando comisiones
        for tx in transactions {
            if tx.is_coinbase() {
                Self::rollback(utxo_set, &spent_entries, &added_outpoints);
                return Err(UtxoError::InvalidBlockCoinbaseRule);
            }

            // Guardamos respaldo de las entradas consumidas antes de aplicar la mutación
            for input in &tx.inputs {
                if let Some(entry) = utxo_set.get(&input.previous_outpoint) {
                    spent_entries.push((input.previous_outpoint, entry.clone()));
                }
            }

            let fee = match utxo_set.apply_transaction(tx, height) {
                Ok(f) => f,
                Err(e) => {
                    Self::rollback(utxo_set, &spent_entries, &added_outpoints);
                    return Err(e);
                }
            };

            let tx_id = tx.tx_id();
            for (index, output) in tx.outputs.iter().enumerate() {
                if !output.recipient_pubkey_hash.is_zero() || output.is_confidential() {
                    added_outpoints.push(rots_tx::OutPoint::new(tx_id, index as u32));
                }
            }

            total_fees = match total_fees.checked_add(fee) {
                Ok(f) => f,
                Err(_) => {
                    Self::rollback(utxo_set, &spent_entries, &added_outpoints);
                    return Err(UtxoError::InvalidFeeCalculation);
                }
            };
        }

        // 3. Verificación de emisión y subsidio Coinbase sin Look-Ahead Bias
        let subsidy = match BlockRewardCalculator::block_reward_with_recycling(height, total_blocks, recycled_portion) {
            Ok(s) => s,
            Err(e) => {
                Self::rollback(utxo_set, &spent_entries, &added_outpoints);
                return Err(UtxoError::MonetaryError(e.to_string()));
            }
        };

        let allowed_coinbase = match subsidy.checked_add(total_fees) {
            Ok(a) => a,
            Err(_) => {
                Self::rollback(utxo_set, &spent_entries, &added_outpoints);
                return Err(UtxoError::InvalidFeeCalculation);
            }
        };

        let claimed_coinbase = match coinbase_tx.total_output_amount() {
            Ok(c) => c,
            Err(_) => {
                Self::rollback(utxo_set, &spent_entries, &added_outpoints);
                return Err(UtxoError::InvalidFeeCalculation);
            }
        };

        if claimed_coinbase > allowed_coinbase {
            Self::rollback(utxo_set, &spent_entries, &added_outpoints);
            return Err(UtxoError::InvalidCoinbaseSubsidy {
                claimed: claimed_coinbase.as_atomic(),
                allowed: allowed_coinbase.as_atomic(),
            });
        }

        // 4. Aplicar la transacción Coinbase
        utxo_set.apply_coinbase(coinbase_tx, height);

        Ok(total_fees)
    }

    /// Revierte de forma atómica todas las mutaciones realizadas sobre el conjunto UTXO.
    fn rollback(
        utxo_set: &mut UtxoSet,
        spent_entries: &[(rots_tx::OutPoint, crate::entry::UtxoEntry)],
        added_outpoints: &[rots_tx::OutPoint],
    ) {
        for outpoint in added_outpoints {
            utxo_set.remove(outpoint);
        }
        for (outpoint, entry) in spent_entries {
            utxo_set.insert(*outpoint, entry.clone());
        }
    }

    /// Simula la ejecución secuencial de un conjunto de transacciones sobre una copia del estado UTXO
    /// y calcula la suma total exacta de comisiones recolectadas.
    pub fn compute_block_fees(
        utxo_set: &UtxoSet,
        transactions: &[Transaction],
        height: BlockHeight,
    ) -> Result<Amount, UtxoError> {
        let mut sim_set = utxo_set.clone();
        let mut total_fees = Amount::ZERO;

        for tx in transactions {
            if tx.is_coinbase() {
                return Err(UtxoError::InvalidBlockCoinbaseRule);
            }
            let fee = sim_set.apply_transaction(tx, height)?;
            total_fees = total_fees
                .checked_add(fee)
                .map_err(|_| UtxoError::InvalidFeeCalculation)?;
        }

        Ok(total_fees)
    }
}
