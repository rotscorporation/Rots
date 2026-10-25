//! Errores para operaciones de hash y estructuras Merkle.

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoHashError {
    /// Longitud de bytes inválida al intentar construir un Hash.
    InvalidLength { expected: usize, found: usize },
    /// Formato hexadecimal corrupto o inválido.
    InvalidHexFormat,
    /// El árbol de Merkle no puede construirse con un conjunto vacío de hojas.
    EmptyMerkleTree,
    /// El índice de hoja está fuera de los límites del árbol.
    LeafIndexOutOfBounds { index: usize, total: usize },
    /// Prueba de Merkle inválida o corrupta.
    InvalidProof,
}

impl fmt::Display for CryptoHashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, found } => {
                write!(f, "Longitud de hash inválida: se esperaban {expected} bytes, se encontraron {found}")
            }
            Self::InvalidHexFormat => write!(f, "Cadena hexadecimal no válida"),
            Self::EmptyMerkleTree => write!(f, "No se puede construir un árbol de Merkle sin hojas"),
            Self::LeafIndexOutOfBounds { index, total } => {
                write!(f, "Índice de hoja {index} fuera de rango (total de hojas: {total})")
            }
            Self::InvalidProof => write!(f, "La prueba de Merkle no coincide con la raíz calculada"),
        }
    }
}

impl std::error::Error for CryptoHashError {}
