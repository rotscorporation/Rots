//! Gestión del calendario de épocas para la rotación dinámica de comités BFT.

use core::fmt;
use rots_types::BlockHeight;

/// Bloques por defecto que conforman una época de consenso (~33 minutos a 2 seg/bloque).
pub const DEFAULT_BLOCKS_PER_EPOCH: u64 = 1_000;

/// Identificador fuertemente tipado de época de consenso.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EpochNumber(u64);

impl EpochNumber {
    pub const GENESIS: Self = Self(0);

    #[inline]
    pub const fn new(val: u64) -> Self {
        Self(val)
    }

    #[inline]
    pub const fn as_u64(&self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn next(&self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for EpochNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Época #{}", self.0)
    }
}

/// Calendario determinista de épocas en la red Rots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochSchedule {
    pub blocks_per_epoch: u64,
}

impl Default for EpochSchedule {
    fn default() -> Self {
        Self {
            blocks_per_epoch: DEFAULT_BLOCKS_PER_EPOCH,
        }
    }
}

impl EpochSchedule {
    pub fn new(blocks_per_epoch: u64) -> Self {
        Self {
            blocks_per_epoch: blocks_per_epoch.max(10),
        }
    }

    /// Calcula la época correspondiente a una altura de bloque dada.
    #[inline]
    pub fn epoch_at_height(&self, height: BlockHeight) -> EpochNumber {
        EpochNumber(height.as_u64() / self.blocks_per_epoch.max(1))
    }

    /// Determina si una altura de bloque dada es la frontera de una nueva época.
    #[inline]
    pub fn is_epoch_boundary(&self, height: BlockHeight) -> bool {
        let bpe = self.blocks_per_epoch.max(1);
        height.as_u64() > 0 && height.as_u64().is_multiple_of(bpe)
    }

    /// Retorna la altura del primer bloque de la época indicada.
    #[inline]
    pub fn first_block_of_epoch(&self, epoch: EpochNumber) -> BlockHeight {
        BlockHeight::new(epoch.as_u64().saturating_mul(self.blocks_per_epoch.max(1)))
    }
}
