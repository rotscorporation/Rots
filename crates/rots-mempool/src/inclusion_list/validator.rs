//! Validador de cumplimiento de listas de inclusión forzada en bloques propuestos.

use std::collections::HashSet;
use rots_crypto_hash::Hash512;
use rots_crypto_zk::PqcNullifier;
use rots_tx::{OutPoint, Transaction};
use rots_types::BlockHeight;
use rots_utxo::UtxoSet;

use crate::error::MempoolError;
use crate::inclusion_list::entry::InclusionList;

/// Validador del protocolo anti-censura de listas de inclusión (crLists).
pub struct InclusionListValidator;

impl InclusionListValidator {
    /// Valida que el bloque propuesto cumpla estrictamente con la crList activa.
    ///
    /// Regla fundamental: Toda transacción en la crList debe estar en el bloque, A MENOS QUE:
    /// 1. El bloque ya esté saturado a su capacidad máxima (`current_weight + tx_size > max_block_weight_bytes`).
    /// 2. Alguna entrada de la transacción obligatoria entre en conflicto directo con una transacción ya incluida.
    pub fn validate_block_against_crlist(
        block_transactions: &[Transaction],
        crlist: &InclusionList,
        max_block_weight_bytes: usize,
    ) -> Result<(), MempoolError> {
        Self::validate_block_internal(block_transactions, crlist, max_block_weight_bytes, None)
    }

    /// Valida el cumplimiento de la crList teniendo en cuenta el estado UTXO vigente:
    /// cualquier transacción de la crList que ya no sea válida contra `utxo_set` (p. ej. porque su
    /// UTXO o nullifier se gastó en un bloque previo) se excusa legítimamente sin generar falsos positivos.
    pub fn validate_block_against_crlist_with_utxo(
        block_transactions: &[Transaction],
        crlist: &InclusionList,
        max_block_weight_bytes: usize,
        utxo_set: &UtxoSet,
        current_height: BlockHeight,
    ) -> Result<(), MempoolError> {
        Self::validate_block_against_crlist_with_utxo_for_shard(
            block_transactions,
            crlist,
            max_block_weight_bytes,
            utxo_set,
            current_height,
            rots_utxo::ShardId::BEACON,
        )
    }

    /// Valida el cumplimiento de la crList para cualquier `shard_id` (A-06).
    pub fn validate_block_against_crlist_with_utxo_for_shard(
        block_transactions: &[Transaction],
        crlist: &InclusionList,
        max_block_weight_bytes: usize,
        utxo_set: &UtxoSet,
        current_height: BlockHeight,
        shard_id: rots_utxo::ShardId,
    ) -> Result<(), MempoolError> {
        Self::validate_block_internal(
            block_transactions,
            crlist,
            max_block_weight_bytes,
            Some((utxo_set, current_height, shard_id)),
        )
    }

    fn validate_block_internal(
        block_transactions: &[Transaction],
        crlist: &InclusionList,
        max_block_weight_bytes: usize,
        utxo_ctx: Option<(&UtxoSet, BlockHeight, rots_utxo::ShardId)>,
    ) -> Result<(), MempoolError> {
        if crlist.is_empty() {
            return Ok(());
        }

        let mut included_tx_ids: HashSet<Hash512> = HashSet::new();
        let mut spent_outpoints_in_block: HashSet<OutPoint> = HashSet::new();
        let mut spent_nullifiers_in_block: HashSet<PqcNullifier> = HashSet::new();
        let mut spent_leaves_in_block: HashSet<u64> = HashSet::new();

        let mut current_block_weight: usize = 0;

        for tx in block_transactions {
            included_tx_ids.insert(tx.tx_id());
            current_block_weight = current_block_weight.saturating_add(tx.size_bytes());

            for input in &tx.inputs {
                if input.is_coinbase() {
                    continue;
                }
                if let Some(ref nullifier) = input.nullifier {
                    spent_nullifiers_in_block.insert(*nullifier);
                } else if !input.is_confidential() {
                    spent_outpoints_in_block.insert(input.previous_outpoint);
                }
                if input.is_confidential() {
                    if let Some(ref branch) = input.merkle_branch {
                        spent_leaves_in_block.insert(branch.leaf_index);
                    }
                }
            }
        }

        for required_tx in &crlist.required_transactions {
            let required_id = required_tx.tx_id();

            if included_tx_ids.contains(&required_id) {
                continue;
            }

            // Excepción 1: ¿Entró en conflicto con otra transacción del bloque?
            let has_conflict = required_tx.inputs.iter().any(|input| {
                if let Some(ref nullifier) = input.nullifier {
                    if spent_nullifiers_in_block.contains(nullifier) {
                        return true;
                    }
                } else if !input.is_confidential()
                    && !input.is_coinbase()
                    && spent_outpoints_in_block.contains(&input.previous_outpoint)
                {
                    return true;
                }
                if input.is_confidential() {
                    if let Some(ref branch) = input.merkle_branch {
                        if spent_leaves_in_block.contains(&branch.leaf_index) {
                            return true;
                        }
                    }
                }
                false
            });

            if has_conflict {
                continue;
            }

            // Excepción 2: ¿El bloque estaba saturado y físicamente no cabía? (con checked_add anti-overflow)
            let tx_size = required_tx.size_bytes();
            let would_exceed = match current_block_weight.checked_add(tx_size) {
                Some(total) => total > max_block_weight_bytes,
                None => true,
            };
            if would_exceed {
                continue;
            }

            // Excepción 3: Si disponemos de UtxoSet, verificar que la tx obligatoria siga siendo válida en `shard_id`
            if let Some((utxo_set, height, shard_id)) = utxo_ctx {
                if utxo_set
                    .validate_transaction_for_shard(required_tx, height, false, shard_id)
                    .is_err()
                {
                    continue;
                }
            }

            return Err(MempoolError::InclusionListViolation {
                omitted_tx_id: required_id,
                reason: format!(
                    "El bloque tenía espacio disponible (peso actual: {current_block_weight} B, requerido: {tx_size} B, límite: {max_block_weight_bytes} B) y omitió una transacción obligatoria de la crList"
                ),
            });
        }

        Ok(())
    }
}
