//! Almacenamiento y carga de claves post-cuánticas de validadores para el clúster.

use std::fs;
use std::path::Path;

use rots_crypto_pqc::{MlDsa87KeyPair, MlDsa87PublicKey, MlDsa87SecretKey};

/// Gestor de claves criptográficas para validadores de clúster.
pub struct ClusterKeyManager;

impl ClusterKeyManager {
    /// Guarda un par de claves en disco en formato binario continuo (pk + sk).
    pub fn save_keypair(path: &Path, keypair: &MlDsa87KeyPair) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Error al crear directorio para claves {}: {}", parent.display(), e))?;
        }

        let mut data = Vec::with_capacity(MlDsa87PublicKey::BYTE_SIZE + MlDsa87SecretKey::BYTE_SIZE);
        data.extend_from_slice(keypair.public_key().as_bytes());
        data.extend_from_slice(keypair.secret_key().as_bytes());

        fs::write(path, data)
            .map_err(|e| format!("Error al escribir clave de validador en {}: {}", path.display(), e))?;

        Ok(())
    }

    /// Carga un par de claves desde disco.
    pub fn load_keypair(path: &Path) -> Result<MlDsa87KeyPair, String> {
        if !path.exists() {
            return Err(format!("El archivo de clave de validador no existe: {}", path.display()));
        }

        let data = fs::read(path)
            .map_err(|e| format!("Error al leer clave {}: {}", path.display(), e))?;

        let expected_len = MlDsa87PublicKey::BYTE_SIZE + MlDsa87SecretKey::BYTE_SIZE;
        if data.len() != expected_len {
            return Err(format!(
                "Longitud de clave inválida en {}: esperados {} bytes, encontrados {}",
                path.display(),
                expected_len,
                data.len()
            ));
        }

        let pk_slice = &data[..MlDsa87PublicKey::BYTE_SIZE];
        let sk_slice = &data[MlDsa87PublicKey::BYTE_SIZE..];

        let pk = MlDsa87PublicKey::try_from_slice(pk_slice)
            .map_err(|e| format!("Error al deserializar clave pública de validador: {}", e))?;
        let sk = MlDsa87SecretKey::try_from_slice(sk_slice)
            .map_err(|e| format!("Error al deserializar clave privada de validador: {}", e))?;

        Ok(MlDsa87KeyPair::from_parts(pk, sk))
    }

    /// Genera y guarda un nuevo par de claves si no existe, o lo carga si ya existe en disco.
    pub fn get_or_create(path: &Path) -> Result<MlDsa87KeyPair, String> {
        if path.exists() {
            Self::load_keypair(path)
        } else {
            let kp = MlDsa87KeyPair::generate()
                .map_err(|e| format!("Error al generar par ML-DSA-87: {}", e))?;
            Self::save_keypair(path, &kp)?;
            Ok(kp)
        }
    }
}
