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

        // Clonamos el estado de respaldo para garantizar atomicidad estricta
        let mut backup_set = utxo_set.clone();
        let mut total_fees = Amount::ZERO;

        // 2. Aplicamos secuencialmente cada transacción regular acumulando comisiones
        for tx in transactions {
            if tx.is_coinbase() {
                return Err(UtxoError::InvalidBlockCoinbaseRule);
            }

            let fee = backup_set.apply_transaction(tx, height)?;
            total_fees = total_fees
                .checked_add(fee)
                .map_err(|_| UtxoError::InvalidFeeCalculation)?;
        }

        // 3. Verificación de emisión y subsidio Coinbase sin Look-Ahead Bias
        let subsidy = BlockRewardCalculator::block_reward_with_recycling(height, total_blocks, recycled_portion)
            .map_err(|e| UtxoError::MonetaryError(e.to_string()))?;

        let allowed_coinbase = subsidy
            .checked_add(total_fees)
            .map_err(|_| UtxoError::InvalidFeeCalculation)?;

        let claimed_coinbase = coinbase_tx
            .total_output_amount()
            .map_err(|_| UtxoError::InvalidFeeCalculation)?;

        if claimed_coinbase > allowed_coinbase {
            return Err(UtxoError::InvalidCoinbaseSubsidy {
                claimed: claimed_coinbase.as_atomic(),
                allowed: allowed_coinbase.as_atomic(),
            });
        }

        // 4. Aplicar la transacción Coinbase
        backup_set.apply_coinbase(coinbase_tx, height);

        // 5. Commit atómico: sustituimos el estado oficial por el conjunto validado
        *utxo_set = backup_set;

        Ok(total_fees)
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
