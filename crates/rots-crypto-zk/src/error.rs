//! Definición de errores para el subsistema de pruebas Zero-Knowledge y balances confidenciales.

use std::fmt;

/// Errores surgidos durante la verificación de compromisos de Pedersen y pruebas de balance.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum ZkError {
    /// El punto comprimido de la curva Ristretto255 es inválido o no decodificable.
    InvalidCurvePoint,
    /// La ecuación homomórfica de conservación de saldo no se cumple:
    /// $\sum C_{in} - \sum C_{out} - Fee \neq C_{excess}$.
    BalanceMismatch,
    /// La firma Schnorr del exceso de cegado ($\Delta r \cdot H$) es matemáticamente inválida.
    InvalidExcessSignature,
    /// Fallo en la verificación de la prueba de rango (el valor podría ser negativo o desbordar).
    InvalidRangeProof(String),
    /// Error de serialización o deserialización de datos criptográficos.
    Serialization(String),
}

impl std::error::Error for ZkError {}

impl fmt::Display for ZkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCurvePoint => write!(f, "Punto Ristretto255 inválido para compromiso de Pedersen"),
            Self::BalanceMismatch => {
                write!(
                    f,
                    "Discrepancia en la suma de compromisos de balance: entradas != salidas + comisión"
                )
            }
            Self::InvalidExcessSignature => {
                write!(f, "Firma de exceso Schnorr inválida sobre el generador de cegado H")
            }
            Self::InvalidRangeProof(msg) => write!(f, "Prueba de rango inválida: {}", msg),
            Self::Serialization(e) => write!(f, "Error de serialización ZK: {}", e),
        }
    }
}
