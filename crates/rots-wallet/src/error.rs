//! Definición de errores del subsistema de billetera soberana y keystore.

use std::fmt;

/// Errores que pueden ocurrir durante la creación, cifrado o apertura de una billetera.
#[derive(Debug)]
pub enum WalletError {
    /// Error de entrada/salida (I/O).
    Io(std::io::Error),
    /// La contraseña ingresada es incorrecta o el archivo de billetera fue adulterado.
    InvalidPassword,
    /// El archivo de billetera no contiene los bytes mágicos válidos 'ROTW'.
    InvalidMagic([u8; 4]),
    /// Versión de formato de billetera no soportada.
    UnsupportedVersion(u32),
    /// Esquema post-cuántico desconocido.
    UnknownScheme(u8),
    /// Archivo de keystore dañado o incompleto.
    CorruptedKeystore(String),
    /// Error en la función de derivación de claves Argon2id.
    KdfError(String),
    /// Error criptográfico en operaciones post-cuánticas.
    PqcError(String),
    /// Frase semilla de recuperación inválida o corrupta.
    InvalidMnemonic(String),
    /// Ya existe un archivo de billetera en la ruta indicada.
    WalletAlreadyExists(String),
    /// No se encontró el archivo de billetera en la ruta indicada.
    WalletNotFound(String),
    /// Error en la construcción o firma de transacción.
    TransactionError(String),
}

impl std::error::Error for WalletError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "Error de E/S en billetera: {}", e),
            Self::InvalidPassword => {
                write!(f, "Contraseña incorrecta o firma de integridad MAC no válida")
            }
            Self::InvalidMagic(m) => write!(f, "Cabecera de archivo de billetera inválida: {:?}", m),
            Self::UnsupportedVersion(v) => write!(f, "Versión de billetera no soportada: {}", v),
            Self::UnknownScheme(s) => write!(f, "Esquema criptográfico desconocido en billetera: 0x{:02X}", s),
            Self::CorruptedKeystore(msg) => write!(f, "Archivo de billetera corrupto: {}", msg),
            Self::KdfError(msg) => write!(f, "Fallo en derivación de clave Argon2id: {}", msg),
            Self::PqcError(msg) => write!(f, "Fallo en criptografía post-cuántica: {}", msg),
            Self::InvalidMnemonic(msg) => write!(f, "Frase semilla inválida: {}", msg),
            Self::WalletAlreadyExists(p) => write!(f, "Ya existe una billetera en la ruta: {}", p),
            Self::WalletNotFound(p) => write!(f, "No se encontró ningún archivo de billetera en: {}", p),
            Self::TransactionError(msg) => write!(f, "Error en transacción de billetera: {}", msg),
        }
    }
}

impl From<std::io::Error> for WalletError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rots_crypto_pqc::PqcError> for WalletError {
    fn from(e: rots_crypto_pqc::PqcError) -> Self {
        Self::PqcError(e.to_string())
    }
}

impl From<rots_storage::StorageError> for WalletError {
    fn from(e: rots_storage::StorageError) -> Self {
        match e {
            rots_storage::StorageError::Io(io) => WalletError::Io(io),
            rots_storage::StorageError::ChecksumMismatch { expected, actual } => {
                WalletError::CorruptedKeystore(format!(
                    "Fallo de integridad: Checksum BLAKE3-512 no coincide (esperado: {expected}, calculado: {actual})"
                ))
            }
            other => WalletError::CorruptedKeystore(other.to_string()),
        }
    }
}
