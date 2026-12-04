//! Errores del sistema de staking dinámico y gestión de épocas.

use core::fmt;
use rots_crypto_hash::Hash512;
use rots_types::Amount;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StakingError {
    /// El depósito en garantía es inferior al umbral mínimo requerido.
    InsufficientStake {
        provided: Amount,
        required: Amount,
    },
    /// El candidato a validador ya se encuentra registrado.
    CandidateAlreadyExists(Hash512),
    /// El candidato a validador no existe en el registro.
    CandidateNotFound(Hash512),
    /// El candidato se encuentra inhabilitado o penalizado (slashed).
    CandidateSlashed(Hash512),
    /// El candidato ya tiene un retiro en proceso (unbonding).
    UnbondingAlreadyPending(Hash512),
    /// El candidato no se encuentra en estado de retiro (unbonding).
    NotUnbonding(Hash512),
    /// Intento de desbloquear fondos antes de finalizar el periodo de enfriamiento (cooldown).
    UnbondingNotMatured {
        current_block: u64,
        release_block: u64,
    },
    /// Prueba de equivocación (doble firma) inválida.
    InvalidEquivocationProof(String),
    /// El comité no cuenta con suficientes validadores activos para alcanzar quórum.
    InsufficientActiveValidators {
        active: usize,
        minimum_required: usize,
    },
    /// Desbordamiento aritmético en el cálculo o acumulación de stake.
    ArithmeticOverflow,
    /// Error en la construcción o validación de un comité de validadores.
    InvalidCommittee(String),
    /// Entropía de faro insuficiente o inválida para la elección de época.
    InvalidBeaconEntropy(String),
    /// Delegación no encontrada para el par (delegador, validador).
    DelegationNotFound {
        delegator: Hash512,
        validator_id: Hash512,
    },
    /// Tasa de comisión fuera del rango permitido [0, 10_000] bps.
    InvalidCommissionRate(u16),
    /// Monto inválido (cero o superior al balance disponible).
    InvalidAmount,
}

impl fmt::Display for StakingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsufficientStake { provided, required } => {
                write!(f, "Stake insuficiente: {} (mínimo requerido: {})", provided, required)
            }
            Self::CandidateAlreadyExists(id) => write!(f, "Candidato ya registrado: {}", id),
            Self::CandidateNotFound(id) => write!(f, "Candidato no encontrado: {}", id),
            Self::CandidateSlashed(id) => write!(f, "El candidato {} ha sido penalizado (slashed)", id),
            Self::UnbondingAlreadyPending(id) => write!(f, "El candidato {} ya tiene un retiro en proceso", id),
            Self::NotUnbonding(id) => write!(f, "El candidato {} no se encuentra en estado de retiro (unbonding)", id),
            Self::UnbondingNotMatured { current_block, release_block } => write!(
                f,
                "Periodo de unbonding no maduro: bloque actual {}, liberación en {}",
                current_block, release_block
            ),
            Self::InvalidEquivocationProof(msg) => write!(f, "Prueba de equivocación inválida: {}", msg),
            Self::InsufficientActiveValidators { active, minimum_required } => write!(
                f,
                "Validadores activos insuficientes: {} (mínimo requerido: {})",
                active, minimum_required
            ),
            Self::ArithmeticOverflow => write!(f, "Desbordamiento aritmético en operación de stake"),
            Self::InvalidCommittee(msg) => write!(f, "Comité de validadores inválido: {}", msg),
            Self::InvalidBeaconEntropy(msg) => write!(f, "Entropía de faro inválida: {}", msg),
            Self::DelegationNotFound { delegator, validator_id } => write!(
                f,
                "Delegación no encontrada del delegador {} hacia el validador {}",
                delegator, validator_id
            ),
            Self::InvalidCommissionRate(bps) => {
                write!(f, "Tasa de comisión inválida: {} bps (máximo 10000)", bps)
            }
            Self::InvalidAmount => write!(f, "Monto de staking o delegación inválido"),
        }
    }
}

impl std::error::Error for StakingError {}
