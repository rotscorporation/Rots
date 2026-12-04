//! Aplicador atómico de bloques sobre el estado UTXO.

use rots_monetary::BlockRewardCalculator;
use rots_tx::Transaction;
use rots_types::{Amount, BlockHeight};

use crate::error::UtxoError;
use crate::set::UtxoSet;

/// Registro de mutaciones delta de una transacción aplicada para reversión atómica LIFO (UTX-01).
struct TxDelta {
    spent_entries: Vec<(rots_tx::OutPoint, crate::entry::UtxoEntry)>,
    spent_nullifiers: Vec<rots_crypto_zk::PqcNullifier>,
    spent_leaves: Vec<u64>,
    added_outpoints: Vec<rots_tx::OutPoint>,
}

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
        if coinbase_tx.is_confidential() || coinbase_tx.outputs.iter().any(|o| o.is_confidential()) {
            let initial_commitments_count = utxo_set.commitment_tree().len();
            Self::rollback(utxo_set, &[], initial_commitments_count);
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Coinbase no puede ser confidencial".into(),
            ));
        }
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
        // Control atómico con reversión por delta LIFO transaccional (VULN-09 / UTX-01)
        let mut applied_deltas: Vec<TxDelta> = Vec::with_capacity(transactions.len());
        let initial_commitments_count = utxo_set.commitment_tree().len();
        let mut total_fees = Amount::ZERO;

        // 1. Verificación estructural de la transacción Coinbase
        if !coinbase_tx.is_coinbase() {
            Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
            return Err(UtxoError::InvalidBlockCoinbaseRule);
        }

        if coinbase_tx.lock_time != height {
            Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
            return Err(UtxoError::InvalidBlockCoinbaseRule);
        }

        // VULN-UTXO-01 / C-04: Prohibir cualquier campo ZK/PQC en Coinbase (permite amount == 0 en Génesis/post-emisión)
        let coinbase_has_forbidden_fields = coinbase_tx.is_confidential()
            || coinbase_tx.outputs.iter().any(|o| {
                o.is_confidential()
                    || o.pqc_commitment.is_some()
                    || o.kem_ciphertext.is_some()
                    || o.encrypted_payload.is_some()
                    || o.commitment.is_some()
                    || o.range_proof.is_some()
            });
        if coinbase_has_forbidden_fields {
            Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Coinbase no puede ser confidencial ni portar campos PQC/ZK".into(),
            ));
        }

        // 2. Aplicamos secuencialmente cada transacción regular acumulando comisiones
        for tx in transactions {
            if tx.is_coinbase() {
                Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                return Err(UtxoError::InvalidBlockCoinbaseRule);
            }

            // Guardamos respaldo de las entradas que tx consumirá
            let mut tx_spent_entries = Vec::with_capacity(tx.inputs.len());
            let mut tx_spent_nullifiers = Vec::new();
            let mut tx_spent_leaves = Vec::new();
            for input in &tx.inputs {
                if input.is_confidential() {
                    if let Some(ref nullifier) = input.nullifier {
                        tx_spent_nullifiers.push(*nullifier);
                    }
                    if let Some(ref branch) = input.merkle_branch {
                        tx_spent_leaves.push(branch.leaf_index);
                    }
                } else if let Some(entry) = utxo_set.get(&input.previous_outpoint) {
                    tx_spent_entries.push((input.previous_outpoint, entry.clone()));
                }
            }

            let fee = match utxo_set.apply_transaction(tx, height) {
                Ok(f) => f,
                Err(e) => {
                    // UTX-01: Si tx falla, NO se encola en applied_deltas.
                    // Esto previene que un nullifier histórico ya gastado sea desmarcado en el rollback.
                    Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                    return Err(e);
                }
            };

            let tx_id = tx.tx_id();
            let mut tx_added_outpoints = Vec::with_capacity(tx.outputs.len());
            for (index, output) in tx.outputs.iter().enumerate() {
                if !output.recipient_pubkey_hash.is_zero() || output.is_confidential() {
                    tx_added_outpoints.push(rots_tx::OutPoint::new(tx_id, index as u32));
                }
            }

            applied_deltas.push(TxDelta {
                spent_entries: tx_spent_entries,
                spent_nullifiers: tx_spent_nullifiers,
                spent_leaves: tx_spent_leaves,
                added_outpoints: tx_added_outpoints,
            });

            total_fees = match total_fees.checked_add(fee) {
                Ok(f) => f,
                Err(_) => {
                    Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                    return Err(UtxoError::InvalidFeeCalculation);
                }
            };
        }

        // 3. Verificación de emisión y subsidio Coinbase sin Look-Ahead Bias
        let subsidy = match BlockRewardCalculator::block_reward_with_recycling(height, total_blocks, recycled_portion) {
            Ok(s) => s,
            Err(e) => {
                Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                return Err(UtxoError::MonetaryError(e.to_string()));
            }
        };

        let allowed_coinbase = match subsidy.checked_add(total_fees) {
            Ok(a) => a,
            Err(_) => {
                Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                return Err(UtxoError::InvalidFeeCalculation);
            }
        };

        let claimed_coinbase = match coinbase_tx.total_output_amount() {
            Ok(c) => c,
            Err(_) => {
                Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                return Err(UtxoError::InvalidFeeCalculation);
            }
        };

        if claimed_coinbase > allowed_coinbase {
            Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
            return Err(UtxoError::InvalidCoinbaseSubsidy {
                claimed: claimed_coinbase.as_atomic(),
                allowed: allowed_coinbase.as_atomic(),
            });
        }

        // 4. Aplicar la transacción Coinbase
        if coinbase_tx.is_confidential() || coinbase_tx.outputs.iter().any(|o| o.is_confidential()) {
            Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Coinbase no puede ser confidencial".into(),
            ));
        }
        utxo_set.apply_coinbase(coinbase_tx, height);

        Ok(total_fees)
    }

    /// Revierte de forma atómica todas las mutaciones realizadas sobre el conjunto UTXO
    /// en orden estrictamente inverso (LIFO).
    ///
    /// Esto previene matemáticamente:
    /// 1. Desmarcado accidental de nullifiers históricos en transacciones fallidas (UTX-01).
    /// 2. Resurrección de UTXOs intra-bloque creados y gastados dentro del mismo bloque (UTX-01).
    fn rollback(
        utxo_set: &mut UtxoSet,
        applied_deltas: &[TxDelta],
        initial_commitments_count: u64,
    ) {
        for delta in applied_deltas.iter().rev() {
            for outpoint in &delta.added_outpoints {
                utxo_set.remove(outpoint);
            }
            for (outpoint, entry) in &delta.spent_entries {
                utxo_set.insert(*outpoint, entry.clone());
            }
            for nullifier in &delta.spent_nullifiers {
                utxo_set.nullifier_set_mut().unmark_spent(nullifier);
            }
            for leaf_idx in &delta.spent_leaves {
                utxo_set.unmark_leaf_spent(*leaf_idx);
            }
        }
        utxo_set.commitment_tree_mut().rollback_to(initial_commitments_count);
        utxo_set.rollback_leaf_commitments(initial_commitments_count as usize);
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
