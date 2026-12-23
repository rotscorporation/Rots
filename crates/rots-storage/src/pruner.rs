//! Política y lógica de poda rodante para el historial de bloques en ROTS.
//!
//! Permite mantener intacto el historial completo de los últimos 31 días (267.840 bloques)
//! y purgar los cuerpos pesados de bloques anteriores, preservando permanentemente
//! los encabezados (`BlockHeader`) para auditoría de la cadena criptográfica.

use rots_types::BlockHeight;

/// Tiempo promedio estimado entre bloques en segundos (10 segundos canónico).
pub const BLOCK_TIME_SECS: u64 = 10;

/// Cantidad de bloques generados por día a 10 segundos por bloque (8.640 bloques/día).
pub const BLOCKS_PER_DAY: u64 = 86_400 / BLOCK_TIME_SECS;

/// Días por defecto de retención de historial de transacciones en los nodos (31 días).
pub const RETENTION_DAYS_DEFAULT: u64 = 31;

/// Bloques de retención correspondientes a la ventana rodante de 31 días (267.840 bloques).
pub const RETENTION_BLOCKS_31_DAYS: u64 = RETENTION_DAYS_DEFAULT * BLOCKS_PER_DAY;

/// Política de poda para el almacenamiento de bloques en disco.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PruningPolicy {
    /// Cantidad de bloques recientes de historial completo que se conservan en disco.
    pub retention_blocks: u64,
    /// Frecuencia con la que se ejecuta el proceso de poda en bloques.
    pub prune_interval_blocks: u64,
    /// Si es `true`, el nodo opera en modo de archivo histórico ilimitado y no poda nada.
    pub is_archival: bool,
}

impl Default for PruningPolicy {
    fn default() -> Self {
        Self::new_31_days()
    }
}

impl PruningPolicy {
    /// Inicializa la política estándar de 31 días (669.600 bloques).
    pub fn new_31_days() -> Self {
        Self {
            retention_blocks: RETENTION_BLOCKS_31_DAYS,
            prune_interval_blocks: 900, // Cada ~1 hora a 4s/bloque
            is_archival: false,
        }
    }

    /// Inicializa una política personalizada en base a días de retención.
    pub fn with_days(days: u64) -> Self {
        Self {
            retention_blocks: days.saturating_mul(BLOCKS_PER_DAY),
            prune_interval_blocks: 360,
            is_archival: false,
        }
    }

    /// Inicializa una política en modo archivo histórico (sin poda).
    pub fn archival() -> Self {
        Self {
            retention_blocks: u64::MAX,
            prune_interval_blocks: u64::MAX,
            is_archival: true,
        }
    }

    /// Determina si corresponde ejecutar un ciclo de poda a la altura actual según el intervalo.
    pub fn should_prune(&self, current_height: BlockHeight) -> bool {
        if self.is_archival || self.prune_interval_blocks == 0 {
            return false;
        }
        if current_height.as_u64() <= self.retention_blocks {
            return false;
        }
        current_height.as_u64() % self.prune_interval_blocks == 0
    }

    /// Calcula la altura mínima que debe conservarse intacta para una altura actual dada.
    pub fn calculate_prune_threshold(&self, current_height: BlockHeight) -> Option<BlockHeight> {
        if self.is_archival || current_height.as_u64() <= self.retention_blocks {
            None
        } else {
            Some(BlockHeight::new(current_height.as_u64() - self.retention_blocks))
        }
    }
}

/// Informe de ejecución de un ciclo de poda de bloques.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PruneReport {
    /// Cantidad de bloques cuyo cuerpo de transacciones fue podado.
    pub pruned_count: u64,
    /// Altura límite por debajo de la cual se efectuó la poda.
    pub pruned_before_height: BlockHeight,
    /// Altura del bloque completo más antiguo que permanece conservado intacto.
    pub oldest_retained_height: BlockHeight,
}
