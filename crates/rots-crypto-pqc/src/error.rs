//! Errores para operaciones criptográficas post-cuánticas (PQC).

use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqcError {
    /// Fallo en la generación de claves.
    KeyGenerationError(String),
    /// Fallo durante el firmado del mensaje.
    SigningError(String),
    /// Firma inválida o no verificada.
    VerificationFailed,
    /// Longitud de clave pública inválida.
    InvalidPublicKeyLength { expected: usize, found: usize },
    /// Longitud de clave privada inválida.
    InvalidSecretKeyLength { expected: usize, found: usize },
    /// Longitud de firma inválida.
    InvalidSignatureLength { expected: usize, found: usize },
    /// Error en la deserialización de tipos post-cuánticos.
    DeserializationError(String),
    /// Error en encapsulación KEM post-cuántica.
    EncapsulationError(String),
    /// Error en decapsulación KEM post-cuántica.
    DecapsulationError(String),
    /// Longitud de texto cifrado KEM inválida.
    InvalidCiphertextLength { expected: usize, found: usize },
    /// Error al descifrar carga útil de monto o datos stealth.
    PayloadDecryptionError(String),
}

impl fmt::Display for PqcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyGenerationError(msg) => write!(f, "Error al generar par de claves PQC: {msg}"),
            Self::SigningError(msg) => write!(f, "Error al generar firma PQC: {msg}"),
            Self::VerificationFailed => write!(f, "Fallo de verificación: la firma PQC es inválida"),
            Self::InvalidPublicKeyLength { expected, found } => {
                write!(f, "Longitud de clave pública inválida: se esperaban {expected} bytes, se encontraron {found}")
            }
            Self::InvalidSecretKeyLength { expected, found } => {
                write!(f, "Longitud de clave privada inválida: se esperaban {expected} bytes, se encontraron {found}")
            }
            Self::InvalidSignatureLength { expected, found } => {
                write!(f, "Longitud de firma inválida: se esperaban {expected} bytes, se encontraron {found}")
            }
            Self::DeserializationError(msg) => write!(f, "Error al deserializar estructura PQC: {msg}"),
            Self::EncapsulationError(msg) => write!(f, "Error en encapsulación ML-KEM: {msg}"),
            Self::DecapsulationError(msg) => write!(f, "Error en decapsulación ML-KEM: {msg}"),
            Self::InvalidCiphertextLength { expected, found } => {
                write!(f, "Longitud de texto cifrado KEM inválida: se esperaban {expected} bytes, se encontraron {found}")
            }
            Self::PayloadDecryptionError(msg) => write!(f, "Error al descifrar carga útil stealth: {msg}"),
        }
    }
}

impl std::error::Error for PqcError {}
