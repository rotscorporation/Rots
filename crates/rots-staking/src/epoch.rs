//! Gestión del calendario de épocas para la rotación dinámica de comités BFT.

use core::fmt;
use rots_types::BlockHeight;

/// Bloques por defecto que conforman una época de consenso (~6.6 minutos a 4 seg/bloque).
pub const DEFAULT_BLOCKS_PER_EPOCH: u64 = 100;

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

    /// Retorna la duración efectiva de época en bloques (mínimo 2 para evitar congelar fronteras).
    #[inline]
    pub fn effective_blocks_per_epoch(&self) -> u64 {
        self.blocks_per_epoch.max(2)
    }

    /// Calcula la época correspondiente a una altura de bloque dada.
    #[inline]
    pub fn epoch_at_height(&self, height: BlockHeight) -> EpochNumber {
        EpochNumber(height.as_u64() / self.effective_blocks_per_epoch())
    }

    /// Determina si una altura de bloque dada es la frontera de una nueva época.
    #[inline]
    pub fn is_epoch_boundary(&self, height: BlockHeight) -> bool {
        let bpe = self.effective_blocks_per_epoch();
        height.as_u64() > 0 && height.as_u64().is_multiple_of(bpe)
    }

    /// Retorna la altura del primer bloque de la época indicada.
    #[inline]
    pub fn first_block_of_epoch(&self, epoch: EpochNumber) -> BlockHeight {
        BlockHeight::new(
            epoch
                .as_u64()
                .saturating_mul(self.effective_blocks_per_epoch()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aud15_b07_effective_blocks_per_epoch_prevents_frozen_boundary() {
        let sched = EpochSchedule { blocks_per_epoch: 1 };
        assert_eq!(sched.effective_blocks_per_epoch(), 2);
        assert!(!sched.is_epoch_boundary(BlockHeight::new(0)));
        assert!(!sched.is_epoch_boundary(BlockHeight::new(1)));
        assert!(sched.is_epoch_boundary(BlockHeight::new(2)));
        assert_eq!(sched.epoch_at_height(BlockHeight::new(0)), EpochNumber::new(0));
        assert_eq!(sched.epoch_at_height(BlockHeight::new(1)), EpochNumber::new(0));
        assert_eq!(sched.epoch_at_height(BlockHeight::new(2)), EpochNumber::new(1));
        assert_eq!(sched.first_block_of_epoch(EpochNumber::new(1)), BlockHeight::new(2));
    }
}
