//! Definición de errores del subsistema de criptografía por umbral (Threshold Cryptography).

use std::fmt;

/// Errores que pueden surgir durante DKG, cifrado por umbral o combinación de cuotas.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum ThresholdError {
    /// Grado de polinomio inválido o umbral fuera de rango.
    InvalidThreshold { threshold: usize, total: usize },
    /// Identificador de participante inválido (debe ser mayor que cero).
    InvalidParticipantId(u32),
    /// La cuota no satisface los compromisos del esquema de Feldman (VSS).
    InvalidVssShare { participant_id: u32 },
    /// Prueba DLEQ (Discrete Log Equality) inválida o cuota de descifrado corrupta.
    InvalidDleqProof { participant_id: u32 },
    /// Cantidad insuficiente de cuotas válidas para alcanzar el umbral de reconstrucción.
    InsufficientShares { available: usize, required: usize },
    /// Punto de la curva elíptica Ristretto255 inválido o no decodificable.
    InvalidCurvePoint,
    /// El tag de autenticación o suma de comprobación del texto cifrado no coincide.
    AuthenticationTagMismatch,
    /// Denominador nulo o participantes duplicados durante interpolación de Lagrange.
    LagrangeInterpolationZeroDenominator,
    /// Error de serialización o deserialización de datos criptográficos.
    Serialization(String),
}

impl std::error::Error for ThresholdError {}

impl fmt::Display for ThresholdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidThreshold { threshold, total } => {
                write!(
                    f,
                    "Umbral inválido: {} requerido sobre un total de {} participantes",
                    threshold, total
                )
            }
            Self::InvalidParticipantId(id) => {
                write!(f, "Identificador de participante inválido: {} (debe ser >= 1)", id)
            }
            Self::InvalidVssShare { participant_id } => {
                write!(
                    f,
                    "La cuota VSS del participante {} no coincide con los compromisos públicos",
                    participant_id
                )
            }
            Self::InvalidDleqProof { participant_id } => {
                write!(
                    f,
                    "Prueba de igualdad de logaritmo discreto (DLEQ) inválida para el participante {}",
                    participant_id
                )
            }
            Self::InsufficientShares { available, required } => {
                write!(
                    f,
                    "Cuotas insuficientes para reconstrucción por umbral: {} disponibles, {} requeridas",
                    available, required
                )
            }
            Self::InvalidCurvePoint => write!(f, "Punto Ristretto255 inválido en la curva"),
            Self::AuthenticationTagMismatch => {
                write!(f, "Tag de autenticación MAC no coincide en el descifrado simétrico")
            }
            Self::LagrangeInterpolationZeroDenominator => {
                write!(
                    f,
                    "Denominador nulo o participantes duplicados durante la interpolación de Lagrange"
                )
            }
            Self::Serialization(e) => write!(f, "Fallo de serialización en criptografía por umbral: {}", e),
        }
    }
}
