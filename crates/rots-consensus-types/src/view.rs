//! Vista o ronda (ViewNumber) en el protocolo de consenso BFT.

use core::fmt;

/// Número de vista / ronda de consenso BFT. Monótonamente creciente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ViewNumber(pub u64);

impl ViewNumber {
    pub const GENESIS: Self = Self(0);

    #[inline]
    pub const fn new(view: u64) -> Self {
        Self(view)
    }

    #[inline]
    pub const fn as_u64(&self) -> u64 {
        self.0
    }

    #[inline]
    pub fn next(&self) -> Self {
        Self(self.0.saturating_add(1))
    }

    #[inline]
    pub fn prev(&self) -> Option<Self> {
        self.0.checked_sub(1).map(Self)
    }
}

impl fmt::Display for ViewNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "View({})", self.0)
    }
}

impl From<u64> for ViewNumber {
    fn from(val: u64) -> Self {
        Self(val)
    }
}
