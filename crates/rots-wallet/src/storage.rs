//! Persistencia atómica crash-safe para archivos de billetera en disco.

use std::path::Path;
use rots_storage::AtomicFile;

use crate::error::WalletError;
use crate::keystore::KeystoreFile;

/// Gestor de almacenamiento en disco para archivos de keystore de ROTS.
pub struct WalletStore;

impl WalletStore {
    /// Guarda un archivo de keystore en disco de forma atómica y segura contra caídas de energía,
    /// con permisos restringidos (`0600` en Unix) y suma de verificación BLAKE3-512.
    pub fn save(path: &Path, keystore: &KeystoreFile) -> Result<(), WalletError> {
        let data = keystore.to_bytes();
        AtomicFile::write_with_checksum_restricted(path, &data).map_err(WalletError::from)
    }

    /// Carga un archivo de keystore desde disco validando rigurosamente su suma de verificación BLAKE3-512 y estructura.
    pub fn load(path: &Path) -> Result<KeystoreFile, WalletError> {
        if !path.exists() {
            return Err(WalletError::WalletNotFound(path.display().to_string()));
        }

        let bytes = AtomicFile::read_with_checksum(path).map_err(WalletError::from)?;
        KeystoreFile::from_bytes(&bytes)
    }

    /// Comprueba si existe un archivo de billetera en la ruta dada.
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }
}
