//! Tipo BlockHeight que representa la altura de un bloque en la cadena.

use core::fmt;

/// Altura de bloque en la cadena (índice secuencial que inicia en 0 para Génesis).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BlockHeight(pub u64);

impl BlockHeight {
    pub const GENESIS: Self = Self(0);

    #[inline]
    pub const fn new(height: u64) -> Self {
        Self(height)
    }

    #[inline]
    pub const fn as_u64(&self) -> u64 {
        self.0
    }

    #[inline]
    pub fn next(&self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }

    #[inline]
    pub fn prev(&self) -> Option<Self> {
        self.0.checked_sub(1).map(Self)
    }

    #[inline]
    pub const fn is_genesis(&self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for BlockHeight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

impl From<u64> for BlockHeight {
    fn from(val: u64) -> Self {
        Self(val)
    }
}
