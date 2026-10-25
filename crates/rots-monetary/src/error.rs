//! Errores del subsistema monetario de ROTS.

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonetaryError {
    /// El mes consultado excede el límite del ciclo de 290 meses.
    MonthOutOfRange(u32),
    /// Desbordamiento aritmético en el cálculo de la curva.
    MathOverflow,
    /// Violación de invariante: la oferta acumulada excede el límite de 100M.
    SupplyCeilingExceeded { current: u128, max: u128 },
    /// Violación de monotonía: la oferta acumulada disminuyó en un bloque posterior.
    NonMonotonicSupply { previous: u128, current: u128 },
    /// Altura de bloque inválida o nula donde se requiere un total positivo.
    InvalidBlockParameters,
}

impl fmt::Display for MonetaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MonthOutOfRange(m) => write!(f, "El mes {m} excede el límite de emisión (máximo 290)"),
            Self::MathOverflow => write!(f, "Desbordamiento aritmético en cálculo de curva"),
            Self::SupplyCeilingExceeded { current, max } => {
                write!(f, "Límite de suministro violado: {current} > {max}")
            }
            Self::NonMonotonicSupply { previous, current } => {
                write!(f, "Suministro no monótono: anterior {previous} > actual {current}")
            }
            Self::InvalidBlockParameters => write!(f, "Parámetros de bloque inválidos para la curva"),
        }
    }
}

impl std::error::Error for MonetaryError {}
