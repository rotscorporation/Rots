//! Tipo Month que modela el índice temporal en meses discretos para la emisión.

use core::fmt;

use crate::error::TypesError;

/// Mes relativo dentro del ciclo de emisión [0, 290].
/// Mes 0 = Octubre 2026.
/// Mes 145 = Mitad de periodo (~Diciembre 2038 / Enero 2039).
/// Mes 290 = Final de emisión (Diciembre 2050).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Month(pub u32);

impl Month {
    pub const START: Self = Self(0);
    pub const MID: Self = Self(145);
    pub const END: Self = Self(290);

    /// Crea un mes asegurando que se encuentre dentro del rango válido.
    pub fn new(index: u32) -> Result<Self, TypesError> {
        if index > Self::END.0 {
            Err(TypesError::InvalidMonth(index))
        } else {
            Ok(Self(index))
        }
    }

    /// Crea un mes saturado al valor máximo (290).
    pub fn new_saturating(index: u32) -> Self {
        Self(index.min(Self::END.0))
    }

    #[inline]
    pub const fn as_u32(&self) -> u32 {
        self.0
    }

    #[inline]
    pub fn next(&self) -> Option<Self> {
        if self.0 < Self::END.0 {
            Some(Self(self.0 + 1))
        } else {
            None
        }
    }
}

impl fmt::Display for Month {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mes {}", self.0)
    }
}

impl TryFrom<u32> for Month {
    type Error = TypesError;

    fn try_from(val: u32) -> Result<Self, Self::Error> {
        Self::new(val)
    }
}
