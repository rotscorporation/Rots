//! Errores del motor de persistencia y almacenamiento en disco.

use core::fmt;
use rots_crypto_hash::Hash512;

#[derive(Debug)]
pub enum StorageError {
    /// Error de entrada/salida a nivel de sistema de archivos.
    Io(std::io::Error),
    /// Bloque no encontrado en almacenamiento por hash o altura.
    BlockNotFound(Hash512),
    /// El bloque fue podado por la política de retención (sus transacciones se han eliminado pero su cabecera se conserva).
    BlockPruned(rots_types::BlockHeight),
    /// Cuenta no encontrada en el almacén de estados.
    AccountNotFound(Hash512),
    /// Certificado QC no encontrado en almacenamiento.
    QcNotFound(Hash512),
    /// Suma de verificación corrupta o fallo de integridad (tamper detectado).
    ChecksumMismatch { expected: Box<Hash512>, actual: Box<Hash512> },
    /// Error de serialización o deserialización de datos binarios.
    SerializationError(String),
    /// Datos corruptos o inconsistentes entre artefactos persistidos en disco.
    CorruptedData(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "Error de E/S en almacenamiento: {e}"),
            Self::BlockNotFound(h) => write!(f, "Bloque no encontrado en disco: {h}"),
            Self::BlockPruned(height) => write!(f, "Bloque en altura #{height} fue podado por política de retención de 31 días"),
            Self::AccountNotFound(addr) => write!(f, "Cuenta no encontrada en el estado consolidado: {addr}"),
            Self::QcNotFound(h) => write!(f, "Certificado QC no encontrado en disco: {h}"),
            Self::ChecksumMismatch { expected, actual } => {
                write!(f, "Fallo de integridad en almacenamiento: esperado {expected}, encontrado {actual}")
            }
            Self::SerializationError(msg) => write!(f, "Fallo de codec en almacenamiento: {msg}"),
            Self::CorruptedData(msg) => write!(f, "Datos corruptos o inconsistentes en almacenamiento: {msg}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<std::io::Error> for StorageError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
