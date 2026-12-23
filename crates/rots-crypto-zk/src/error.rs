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
    /// El árbol acumulador de compromisos alcanzó su capacidad máxima.
    TreeFull,
    /// Hoja no encontrada en el árbol acumulador.
    LeafNotFound(u64),
    /// La prueba de autenticación de Merkle en el acumulador es matemáticamente inválida.
    InvalidMerkleProof,
    /// La raíz ancla del acumulador no coincide con la actual ni con las históricas válidas.
    InvalidAnchorRoot,
    /// Nullifier post-cuántico inválido.
    InvalidNullifier(String),
    /// Firma post-cuántica STARK-friendly (`Poseidon2-XMSS`) inválida o agotada.
    InvalidSignature(String),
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
            Self::TreeFull => write!(f, "Árbol acumulador de compromisos saturado (capacidad máxima alcanzada)"),
            Self::LeafNotFound(idx) => write!(f, "Hoja con índice {} no encontrada en el árbol acumulador", idx),
            Self::InvalidMerkleProof => write!(f, "Prueba de pertenencia Merkle post-cuántica inválida"),
            Self::InvalidAnchorRoot => write!(f, "Raíz de ancla del acumulador expirada o no reconocida en consenso"),
            Self::InvalidNullifier(msg) => write!(f, "Nullifier post-cuántico inválido: {}", msg),
            Self::InvalidSignature(msg) => write!(f, "Firma Poseidon2-XMSS inválida: {}", msg),
        }
    }
}
