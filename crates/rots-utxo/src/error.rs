//! Errores del conjunto UTXO y validación del ledger.

use core::fmt;
use rots_tx::OutPoint;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UtxoError {
    /// El UTXO referenciado no existe o ya fue gastado.
    UtxoNotFound(OutPoint),
    /// Intento de doble gasto en la misma transacción o bloque.
    DoubleSpendAttempt(OutPoint),
    /// Los fondos de las entradas son menores que las salidas.
    InsufficientFunds { total_inputs: u128, total_outputs: u128 },
    /// Tarifa negativa o desbordamiento aritmético en balance.
    InvalidFeeCalculation,
    /// La transacción Coinbase reclama más subsidio o comisiones de las autorizadas.
    InvalidCoinbaseSubsidy { claimed: u128, allowed: u128 },
    /// La clave pública del input no corresponde al hash de la dirección del UTXO.
    PublicKeyHashMismatch,
    /// Fallo criptográfico en la verificación de firma post-cuántica.
    SignatureVerificationFailed(String),
    /// Transacción Coinbase prematura intentando ser gastada antes de su madurez.
    CoinbaseImmature { current_height: u64, created_height: u64, required_maturity: u64 },
    /// Bloque sin transacción Coinbase o con múltiples coinbases.
    InvalidBlockCoinbaseRule,
    /// Fallo en la verificación Zero-Knowledge de transacción confidencial (balance o prueba de rango).
    ConfidentialVerificationFailed(String),
    /// Error monetario en el cálculo del subsidio o emisión determinista.
    MonetaryError(String),
    /// Intento de doble gasto post-cuántico: el Nullifier ya fue gastado previamente.
    NullifierAlreadySpent(rots_crypto_zk::PqcNullifier),
    /// Prueba de autenticación en el árbol acumulador de compromisos inválida.
    InvalidAccumulatorProof(String),
    /// Raíz de ancla del acumulador no válida o expirada.
    InvalidAnchorRoot(rots_crypto_hash::Hash512),
    /// La transacción viola la política de privacidad estricta obligatoria (100% confidencial).
    NonConfidentialTransactionForbidden,
    /// Cuenta consolidada no encontrada en el estado de balance.
    AccountNotFound(rots_crypto_hash::Hash512),
    /// Fondos insuficientes en la cuenta consolidada para debitar el monto requerido.
    InsufficientAccountBalance { available: u128, required: u128 },
    /// Secuencia nonce inválida para la cuenta consolidada (protección anti-replay).
    InvalidAccountNonce { expected: u64, received: u64 },
    /// Desbordamiento aritmético en la cuenta consolidada.
    AccountArithmeticOverflow,
    /// Error de serialización o deserialización de estado de cuentas.
    SerializationError(String),
    /// La transacción tiene un lock_time mayor que la altura actual del bloque.
    TransactionLocked { lock_time: u64, current_height: u64 },
}

impl fmt::Display for UtxoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UtxoNotFound(op) => write!(f, "UTXO no encontrado o ya consumido: {op}"),
            Self::DoubleSpendAttempt(op) => write!(f, "Intento de doble gasto detectado para el outpoint: {op}"),
            Self::InsufficientFunds { total_inputs, total_outputs } => {
                write!(f, "Fondos insuficientes: entradas ({total_inputs}) < salidas ({total_outputs})")
            }
            Self::InvalidFeeCalculation => write!(f, "Cálculo de comisiones inválido"),
            Self::InvalidCoinbaseSubsidy { claimed, allowed } => {
                write!(f, "Subsidio de bloque no permitido: reclamado ({claimed}) > permitido ({allowed})")
            }
            Self::PublicKeyHashMismatch => {
                write!(f, "La clave pública no coincide con el hash del destinatario del UTXO")
            }
            Self::SignatureVerificationFailed(msg) => {
                write!(f, "Fallo de firma criptográfica post-cuántica: {msg}")
            }
            Self::CoinbaseImmature { current_height, created_height, required_maturity } => {
                write!(f, "Coinbase inmaduro: creado en #{created_height}, actual #{current_height}, madurez requerida: {required_maturity}")
            }
            Self::InvalidBlockCoinbaseRule => {
                write!(f, "Regla de coinbase de bloque violada (debe haber exactamente un coinbase al inicio)")
            }
            Self::ConfidentialVerificationFailed(msg) => {
                write!(f, "Fallo de verificación Zero-Knowledge confidencial: {msg}")
            }
            Self::MonetaryError(msg) => {
                write!(f, "Error monetario en subsidio o emisión: {msg}")
            }
            Self::NullifierAlreadySpent(nullifier) => {
                write!(f, "Doble gasto post-cuántico detectado: el Nullifier {nullifier} ya fue gastado")
            }
            Self::InvalidAccumulatorProof(msg) => {
                write!(f, "Prueba de pertenencia en acumulador post-cuántico inválida: {msg}")
            }
            Self::InvalidAnchorRoot(root) => {
                write!(f, "Raíz ancla del acumulador {root} desconocida o expirada en el historial de consenso")
            }
            Self::NonConfidentialTransactionForbidden => {
                write!(f, "Rechazo de política: la transacción viola la privacidad estricta forzosa (100% confidencial)")
            }
            Self::AccountNotFound(addr) => {
                write!(f, "Cuenta no encontrada en el estado consolidado: {addr}")
            }
            Self::InsufficientAccountBalance { available, required } => {
                write!(f, "Saldo insuficiente en cuenta: disponible {available}, requerido {required}")
            }
            Self::InvalidAccountNonce { expected, received } => {
                write!(f, "Nonce de transacción en cuenta inválido: esperado {expected}, recibido {received}")
            }
            Self::AccountArithmeticOverflow => {
                write!(f, "Desbordamiento aritmético en saldo de cuenta consolidada")
            }
            Self::SerializationError(msg) => {
                write!(f, "Error de serialización de cuenta: {msg}")
            }
            Self::TransactionLocked { lock_time, current_height } => {
                write!(f, "Transacción bloqueada por tiempo: lock_time #{lock_time} > altura actual #{current_height}")
            }
        }
    }
}

impl std::error::Error for UtxoError {}
