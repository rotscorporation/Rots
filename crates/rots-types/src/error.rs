//! Tipos de error fundamentales para operaciones primitivas en ROTS.

use core::fmt;

/// Errores derivados de operaciones con tipos primitivos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypesError {
    /// Desbordamiento numérico en cálculo aritmético.
    ArithmeticOverflow,
    /// Subdesbordamiento numérico (underflow).
    ArithmeticUnderflow,
    /// División por cero.
    DivisionByZero,
    /// Mes inválido o fuera de rango.
    InvalidMonth(u32),
    /// Formato de monto inválido.
    InvalidAmountString,
}

impl fmt::Display for TypesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ArithmeticOverflow => write!(f, "Desbordamiento aritmético detectado"),
            Self::ArithmeticUnderflow => write!(f, "Subdesbordamiento aritmético detectado"),
            Self::DivisionByZero => write!(f, "División por cero no permitida"),
            Self::InvalidMonth(m) => write!(f, "El mes {m} está fuera del rango permitido"),
            Self::InvalidAmountString => write!(f, "La cadena no representa un monto de token válido"),
        }
    }
}

impl std::error::Error for TypesError {}
