//! Errores de la Mempool y el subsistema de listas de inclusión forzada.

use core::fmt;
use rots_crypto_hash::Hash512;
use rots_tx::OutPoint;
use rots_utxo::UtxoError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MempoolError {
    /// La transacción ya está presente en la mempool.
    TransactionAlreadyExists(Hash512),
    /// Conflicto: la transacción intenta gastar un outpoint ya reservado por otra transacción no confirmada.
    OutpointConflict { outpoint: Box<OutPoint>, existing_tx_id: Hash512 },
    /// Conflicto post-cuántico: la transacción intenta gastar un Nullifier ya reclamado por otra transacción en mempool.
    NullifierConflict { nullifier: rots_crypto_zk::PqcNullifier, existing_tx_id: Hash512 },
    /// La mempool ha alcanzado su capacidad máxima en número o memoria.
    MempoolFull,
    /// La tasa de comisión (fee rate) es inferior a la tasa mínima requerida por la red.
    FeeRateTooLow { fee_rate: u128, min_required: u128 },
    /// Fallo de validación en el estado UTXO subyacente.
    UtxoValidationFailed(UtxoError),
    /// Violación de censura: el bloque propuesto omitió una transacción obligatoria de la crList sin estar lleno.
    InclusionListViolation { omitted_tx_id: Hash512, reason: String },
    /// Error en criptografía de umbral o verificación de cuotas DLEQ en la mempool a ciegas.
    ThresholdError(String),
    /// El outpoint declarado en una transacción cifrada no existe en el conjunto UTXO (VULN-05).
    OutpointNotFound(Box<OutPoint>),
    /// Falta la prueba de propiedad criptográfica para un outpoint declarado en transacción cifrada (VULN-05).
    MissingOwnershipProof(Box<OutPoint>),
    /// La firma de propiedad del outpoint declarado es inválida o no corresponde a la dirección (VULN-05).
    OwnershipVerificationFailed(Box<OutPoint>),
}

impl fmt::Display for MempoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TransactionAlreadyExists(id) => write!(f, "La transacción ya existe en mempool: {id}"),
            Self::OutpointConflict { outpoint, existing_tx_id } => {
                write!(f, "Conflicto de outpoint {outpoint}: ya reclamado en mempool por {existing_tx_id}")
            }
            Self::NullifierConflict { nullifier, existing_tx_id } => {
                write!(f, "Conflicto de Nullifier {nullifier}: ya reclamado en mempool por {existing_tx_id}")
            }
            Self::MempoolFull => write!(f, "La mempool está saturada"),
            Self::FeeRateTooLow { fee_rate, min_required } => {
                write!(f, "Tasa de comisión insuficiente: {fee_rate} sat/B < mínimo {min_required} sat/B")
            }
            Self::UtxoValidationFailed(e) => write!(f, "Validación UTXO fallida: {e}"),
            Self::InclusionListViolation { omitted_tx_id, reason } => {
                write!(f, "Violación de regla anti-censura crList: transacción {omitted_tx_id} omitida ({reason})")
            }
            Self::ThresholdError(msg) => write!(f, "Error de criptografía por umbral en mempool: {msg}"),
            Self::OutpointNotFound(outpoint) => write!(f, "Outpoint declarado no encontrado en conjunto UTXO: {outpoint}"),
            Self::MissingOwnershipProof(outpoint) => write!(f, "Falta prueba de propiedad para outpoint declarado: {outpoint}"),
            Self::OwnershipVerificationFailed(outpoint) => write!(f, "Verificación de propiedad fallida para outpoint: {outpoint}"),
        }
    }
}

impl std::error::Error for MempoolError {}

impl From<UtxoError> for MempoolError {
    fn from(err: UtxoError) -> Self {
        Self::UtxoValidationFailed(err)
    }
}

impl From<rots_crypto_threshold::ThresholdError> for MempoolError {
    fn from(err: rots_crypto_threshold::ThresholdError) -> Self {
        Self::ThresholdError(err.to_string())
    }
}
