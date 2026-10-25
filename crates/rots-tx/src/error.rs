//! Errores transaccionales en ROTS.

use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxError {
    /// Transacción sin entradas (a menos que sea una transacción Coinbase).
    NoInputs,
    /// Transacción sin salidas.
    NoOutputs,
    /// Índice de entrada fuera de rango al calcular sighash.
    InputIndexOutOfBounds { index: usize, total: usize },
    /// Monto inválido en salida (ej. cero o desbordamiento).
    InvalidOutputAmount,
    /// Serialización binaria de transacción fallida.
    SerializationError(String),
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoInputs => write!(f, "La transacción regular debe contener al menos una entrada"),
            Self::NoOutputs => write!(f, "La transacción debe contener al menos una salida"),
            Self::InputIndexOutOfBounds { index, total } => {
                write!(f, "Índice de entrada {index} fuera de rango (total: {total})")
            }
            Self::InvalidOutputAmount => write!(f, "El monto de la salida es inválido o excede el límite"),
            Self::SerializationError(msg) => write!(f, "Fallo en la serialización de transacción: {msg}"),
        }
    }
}

impl std::error::Error for TxError {}
