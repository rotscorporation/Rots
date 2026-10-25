//! Errores para tipos y mensajes del protocolo de consenso BFT.

use core::fmt;
use rots_crypto_hash::Hash512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusTypeError {
    /// Parámetro de quórum inválido (ej. conjunto de validadores vacío).
    EmptyValidatorSet,
    /// Validador desconocido o no registrado en el comité activo.
    UnknownValidator(Hash512),
    /// Peso de votos insuficiente para alcanzar el quórum (> 2/3).
    InsufficientQuorum { weight: u64, required: u64 },
    /// Firma post-cuántica inválida en un voto o certificado.
    InvalidSignature { voter: Hash512, reason: String },
    /// Estructura de bloque inválida (ej. sin transacciones o sin coinbase).
    InvalidBlockStructure(String),
    /// Discrepancia criptográfica entre el ID del validador y el hash de su clave pública completa.
    InvalidValidatorKeyBinding {
        validator_id: Hash512,
        expected_hash: Hash512,
    },
    /// Validador duplicado por identificador en el comité.
    DuplicateValidatorId(Hash512),
    /// Clave pública duplicada en el comité de validadores.
    DuplicateValidatorPublicKey(Vec<u8>),
    /// Clave pública de validador inválida o vacía.
    InvalidValidatorPublicKey(String),
}

impl fmt::Display for ConsensusTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyValidatorSet => write!(f, "El conjunto de validadores no puede estar vacío"),
            Self::UnknownValidator(id) => write!(f, "Validador desconocido: {id}"),
            Self::InsufficientQuorum { weight, required } => {
                write!(f, "Quórum insuficiente: peso acumulado {weight} < requerido {required}")
            }
            Self::InvalidSignature { voter, reason } => {
                write!(f, "Firma inválida del validador {voter}: {reason}")
            }
            Self::InvalidBlockStructure(msg) => write!(f, "Estructura de bloque inválida: {msg}"),
            Self::InvalidValidatorKeyBinding {
                validator_id,
                expected_hash,
            } => {
                write!(
                    f,
                    "Discrepancia de clave: validator_id {validator_id} no coincide con hash(public_key) {expected_hash}"
                )
            }
            Self::DuplicateValidatorId(id) => {
                write!(f, "Validador duplicado por ID en el comité: {id}")
            }
            Self::DuplicateValidatorPublicKey(_) => {
                write!(f, "Clave pública duplicada en el comité de validadores")
            }
            Self::InvalidValidatorPublicKey(reason) => {
                write!(f, "Clave pública de validador inválida: {reason}")
            }
        }
    }
}

impl std::error::Error for ConsensusTypeError {}
