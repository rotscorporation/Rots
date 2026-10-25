//! Escritura atómica a prueba de caídas del sistema (Crash-Safe Atomic File Writer).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use rots_crypto_hash::{hash512, Hash512};

use crate::error::StorageError;

/// Utilidad para escrituras atómicas en disco con verificación de integridad BLAKE3-512.
pub struct AtomicFile;

impl AtomicFile {
    /// Escribe datos a un archivo de forma estrictamente atómica:
    /// 1. Escribe a un archivo temporal `<path>.tmp`.
    /// 2. Llama a fsync/sync_all para garantizar que los datos físicos alcancen el disco.
    /// 3. Renombra atómicamente el archivo temporal al destino final.
    pub fn write_atomic<P: AsRef<Path>>(path: P, data: &[u8]) -> Result<(), StorageError> {
        let final_path = path.as_ref();
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
        }

        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let pid = std::process::id();
        let count = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_path = PathBuf::from(format!("{}.{}_{}.tmp", final_path.display(), pid, count));

        {
            let mut file = File::create(&tmp_path)?;
            file.write_all(data)?;
            file.sync_all()?;
        }

        fs::rename(&tmp_path, final_path)?;
        Ok(())
    }

    /// Escribe datos precedidos por su suma de comprobación BLAKE3-512 (64 bytes).
    pub fn write_with_checksum<P: AsRef<Path>>(path: P, payload: &[u8]) -> Result<(), StorageError> {
        let checksum = hash512(payload);
        let mut buffer = Vec::with_capacity(64 + payload.len());
        buffer.extend_from_slice(checksum.as_bytes());
        buffer.extend_from_slice(payload);
        Self::write_atomic(path, &buffer)
    }

    /// Lee un archivo validando rigurosamente que el contenido coincida con su suma de comprobación BLAKE3-512.
    pub fn read_with_checksum<P: AsRef<Path>>(path: P) -> Result<Vec<u8>, StorageError> {
        let mut file = File::open(path)?;
        let mut buffer = Vec::new();
        file.read_to_end(&mut buffer)?;

        if buffer.len() < 64 {
            return Err(StorageError::SerializationError(
                "Archivo corrupto: longitud insuficiente para cabecera de checksum".into(),
            ));
        }

        let stored_checksum = Hash512::try_from_slice(&buffer[..64])
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;
        let payload = &buffer[64..];
        let calculated_checksum = hash512(payload);

        if stored_checksum != calculated_checksum {
            return Err(StorageError::ChecksumMismatch {
                expected: Box::new(stored_checksum),
                actual: Box::new(calculated_checksum),
            });
        }

        Ok(payload.to_vec())
    }
}
