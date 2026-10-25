//! Validador de cumplimiento de listas de inclusión forzada en bloques propuestos.

use std::collections::HashSet;
use rots_crypto_hash::Hash512;
use rots_tx::{OutPoint, Transaction};

use crate::error::MempoolError;
use crate::inclusion_list::entry::InclusionList;

/// Validador del protocolo anti-censura de listas de inclusión (crLists).
pub struct InclusionListValidator;

impl InclusionListValidator {
    /// Valida que el bloque propuesto cumpla estrictamente con la crList activa.
    ///
    /// Regla fundamental: Toda transacción en la crList debe estar en el bloque, A MENOS QUE:
    /// 1. El bloque ya esté saturado a su capacidad máxima (`current_weight + tx_size > max_block_weight_bytes`).
    /// 2. O alguna entrada de la transacción obligatoria entre en conflicto directo con una transacción ya incluida.
    pub fn validate_block_against_crlist(
        block_transactions: &[Transaction],
        crlist: &InclusionList,
        max_block_weight_bytes: usize,
    ) -> Result<(), MempoolError> {
        if crlist.is_empty() {
            return Ok(());
        }

        // Conjunto de identificadores de transacciones incluidas en el bloque
        let mut included_tx_ids: HashSet<Hash512> = HashSet::new();
        // Conjunto de outpoints consumidos por las transacciones del bloque
        let mut spent_outpoints_in_block: HashSet<OutPoint> = HashSet::new();

        let mut current_block_weight: usize = 0;

        for tx in block_transactions {
            included_tx_ids.insert(tx.tx_id());
            current_block_weight += tx.size_bytes();

            for input in &tx.inputs {
                spent_outpoints_in_block.insert(input.previous_outpoint);
            }
        }

        // Verificamos cada transacción de la lista de inclusión
        for required_tx in &crlist.required_transactions {
            let required_id = required_tx.tx_id();

            // Si está incluida, cumple la condición
            if included_tx_ids.contains(&required_id) {
                continue;
            }

            // Excepción 1: ¿Entró en conflicto con otra transacción del bloque?
            let has_conflict = required_tx
                .inputs
                .iter()
                .any(|input| spent_outpoints_in_block.contains(&input.previous_outpoint));

            if has_conflict {
                // Justificación legítima: la entrada ya fue consumida por otra transacción en el bloque
                continue;
            }

            // Excepción 2: ¿El bloque estaba saturado y físicamente no cabía?
            let tx_size = required_tx.size_bytes();
            if current_block_weight + tx_size > max_block_weight_bytes {
                // Justificación legítima: el bloque está al límite de capacidad
                continue;
            }

            // Si no está incluida, no hay conflicto y había espacio disponible en el bloque:
            // ¡EL LÍDER HA INTENTADO CENSURAR LA TRANSACCIÓN! El bloque es INVALIDADO.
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
