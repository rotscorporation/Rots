//! Generador de listas de inclusión forzada a partir de transacciones envejecidas en mempool.

use crate::inclusion_list::entry::InclusionList;
use crate::pool::Mempool;

/// Generador de listas crList para obligar a la inclusión de transacciones pendientes.
pub struct InclusionListGenerator;

impl InclusionListGenerator {
    /// Tiempo mínimo en segundos que una transacción debe haber permanecido en mempool para ser postulada a la crList.
    pub const DEFAULT_MIN_AGE_SECS: u64 = 5;

    /// Construye una crList con las transacciones que han estado esperando en la mempool.
    pub fn generate_crlist(
        mempool: &Mempool,
        current_time: u64,
        min_age_seconds: u64,
        max_items: usize,
    ) -> InclusionList {
        let mut candidates: Vec<_> = mempool
            .entries()
            .filter(|e| current_time.saturating_sub(e.received_timestamp) >= min_age_seconds)
            .collect();

        // Priorizamos por mayor tasa de comisión
        candidates.sort_by_key(|a| std::cmp::Reverse(a.fee_rate));

        let selected = candidates
            .into_iter()
            .take(max_items)
            .map(|e| e.transaction.clone())
            .collect();

        InclusionList::new(selected)
    }
}
