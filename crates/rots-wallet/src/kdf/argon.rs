//! Derivación de claves resistente a ataques por fuerza bruta mediante Argon2id.

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroize;

use crate::error::WalletError;

/// Longitud de la sal aleatoria en bytes (256 bits).
pub const KDF_SALT_SIZE: usize = 32;

/// Longitud del material de clave derivado (64 bytes: 32 bytes para cifrado + 32 bytes para MAC).
/// La clave de cifrado resultante de 32 bytes es expandida mediante BLAKE3-XOF en `cipher.rs`
/// para generar un flujo de cifrado (keystream) de longitud arbitraria adaptado al tamaño
/// exacto de las claves privadas post-cuánticas (ej. Falcon-1024 con ~1281 bytes, ML-DSA-87 con 4896 bytes).
pub const KDF_OUTPUT_SIZE: usize = 64;

/// Parámetros de seguridad de derivación de contraseña basados en Argon2id.
pub struct ArgonKdf;

impl ArgonKdf {
    /// Deriva 64 bytes de material de clave a partir de la contraseña del usuario y una sal criptográfica.
    ///
    /// Retorna una tupla `(cipher_key, mac_key)` de 32 bytes cada una.
    pub fn derive_keys(
        password: &str,
        salt: &[u8; KDF_SALT_SIZE],
    ) -> Result<([u8; 32], [u8; 32]), WalletError> {
        let params = Params::new(
            64 * 1024, // 64 MiB de memoria RAM para resistir ataques por hardware ASIC/GPU
            3,         // 3 iteraciones de cómputo
            1,         // 1 hilo de procesamiento
            Some(KDF_OUTPUT_SIZE),
        )
        .map_err(|e| WalletError::KdfError(e.to_string()))?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut output = [0u8; KDF_OUTPUT_SIZE];
        argon2
            .hash_password_into(password.as_bytes(), salt, &mut output)
            .map_err(|e| WalletError::KdfError(e.to_string()))?;

        let mut cipher_key = [0u8; 32];
        let mut mac_key = [0u8; 32];

        cipher_key.copy_from_slice(&output[0..32]);
        mac_key.copy_from_slice(&output[32..64]);

        output.zeroize();

        Ok((cipher_key, mac_key))
    }
}
