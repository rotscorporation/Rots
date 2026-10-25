//! Errores del motor de consenso BFT.

use core::fmt;
use rots_consensus_types::ConsensusTypeError;
use rots_crypto_hash::Hash512;
use rots_mempool::MempoolError;
use rots_utxo::UtxoError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BftError {
    /// Propuesta inválida estructural o semánticamente.
    InvalidProposal(String),
    /// La vista propuesta está por detrás de la vista actual del nodo.
    ViewBehindCurrent { current: u64, proposal: u64 },
    /// Violación de regla SafeNode (intento de voto inseguro o no justificado por QC).
    SafetyRuleViolation(String),
    /// Error en la verificación del Certificado de Quórum (QC).
    InvalidQuorumCertificate(ConsensusTypeError),
    /// Intento de doble voto por parte de un validador en la misma vista.
    DuplicateVote(Hash512),
    /// El proponente del bloque no coincide con el líder designado para la vista.
    LeaderMismatch { expected: Box<Hash512>, actual: Box<Hash512> },
    /// Error originado en la validación transaccional o UTXO.
    UtxoError(String),
    /// Violación de regla de lista de inclusión forzada anti-censura (crList).
    InclusionListError(String),
    /// Error originado en el subsistema de criptografía de umbral.
    ThresholdError(String),
    /// Error en pruebas criptográficas Zero-Knowledge.
    ZkError(String),
    /// Error de persistencia en disco del consenso.
    StorageError(String),
}

impl fmt::Display for BftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProposal(msg) => write!(f, "Propuesta BFT inválida: {msg}"),
            Self::ViewBehindCurrent { current, proposal } => {
                write!(f, "Vista atrasada: propuesta ({proposal}) < vista actual ({current})")
            }
            Self::SafetyRuleViolation(msg) => write!(f, "Violación de regla SafeNode BFT: {msg}"),
            Self::InvalidQuorumCertificate(e) => write!(f, "Certificado QC inválido: {e}"),
            Self::DuplicateVote(voter) => write!(f, "Intento de doble voto por el validador: {voter}"),
            Self::LeaderMismatch { expected, actual } => {
                write!(f, "Líder no autorizado: se esperaba {expected}, propuso {actual}")
            }
            Self::UtxoError(msg) => write!(f, "Error en el libro mayor UTXO durante consenso: {msg}"),
            Self::InclusionListError(msg) => write!(f, "Error de censura en crList: {msg}"),
            Self::ThresholdError(msg) => write!(f, "Error de criptografía por umbral en consenso: {msg}"),
            Self::ZkError(msg) => write!(f, "Error de prueba Zero-Knowledge en consenso: {msg}"),
            Self::StorageError(msg) => write!(f, "Error de persistencia del consenso: {msg}"),
        }
    }
}

impl std::error::Error for BftError {}

impl From<ConsensusTypeError> for BftError {
    fn from(err: ConsensusTypeError) -> Self {
        Self::InvalidQuorumCertificate(err)
    }
}

impl From<rots_storage::StorageError> for BftError {
    fn from(err: rots_storage::StorageError) -> Self {
        Self::StorageError(err.to_string())
    }
}

impl From<UtxoError> for BftError {
    fn from(err: UtxoError) -> Self {
        Self::UtxoError(err.to_string())
    }
}

impl From<MempoolError> for BftError {
    fn from(err: MempoolError) -> Self {
        Self::InclusionListError(err.to_string())
    }
}

impl From<rots_crypto_threshold::ThresholdError> for BftError {
    fn from(err: rots_crypto_threshold::ThresholdError) -> Self {
        Self::ThresholdError(err.to_string())
    }
}

impl From<rots_crypto_zk::ZkError> for BftError {
    fn from(err: rots_crypto_zk::ZkError) -> Self {
        Self::ZkError(err.to_string())
    }
}
