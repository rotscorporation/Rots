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

/// Coste de memoria por defecto de Argon2id (64 MiB en KiB).
pub const DEFAULT_ARGON_M_COST: u32 = 64 * 1024;

/// Número de iteraciones por defecto de Argon2id.
pub const DEFAULT_ARGON_T_COST: u32 = 3;

/// Grado de paralelismo por defecto de Argon2id.
pub const DEFAULT_ARGON_P_COST: u32 = 1;

/// Coste mínimo de memoria aceptado al abrir keystores existentes (8 MiB en KiB).
pub const MIN_ARGON_M_COST: u32 = 8 * 1024;

/// Coste máximo de memoria aceptado para evitar DoS por keystores maliciosos (512 MiB en KiB).
pub const MAX_ARGON_M_COST: u32 = 512 * 1024;

/// Máximo número de iteraciones aceptado para evitar DoS por keystores maliciosos.
pub const MAX_ARGON_T_COST: u32 = 32;

/// Parámetros de seguridad de derivación de contraseña basados en Argon2id.
pub struct ArgonKdf;

impl ArgonKdf {
    /// Deriva 64 bytes de material de clave a partir de la contraseña del usuario y una sal criptográfica
    /// utilizando los parámetros recomendados actuales.
    ///
    /// Retorna una tupla `(cipher_key, mac_key)` de 32 bytes cada una.
    pub fn derive_keys(
        password: &str,
        salt: &[u8; KDF_SALT_SIZE],
    ) -> Result<([u8; 32], [u8; 32]), WalletError> {
        Self::derive_keys_with_params(
            password,
            salt,
            DEFAULT_ARGON_M_COST,
            DEFAULT_ARGON_T_COST,
            DEFAULT_ARGON_P_COST,
        )
    }

    /// Deriva `(cipher_key, mac_key)` con parámetros Argon2id explícitos y acotados contra DoS.
    pub fn derive_keys_with_params(
        password: &str,
        salt: &[u8; KDF_SALT_SIZE],
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<([u8; 32], [u8; 32]), WalletError> {
        if !(MIN_ARGON_M_COST..=MAX_ARGON_M_COST).contains(&m_cost) {
            return Err(WalletError::KdfError(format!(
                "Parámetro m_cost de Argon2id fuera de rango seguro: {}",
                m_cost
            )));
        }
        if t_cost == 0 || t_cost > MAX_ARGON_T_COST {
            return Err(WalletError::KdfError(format!(
                "Parámetro t_cost de Argon2id fuera de rango seguro: {}",
                t_cost
            )));
        }
        if p_cost == 0 || p_cost > 16 {
            return Err(WalletError::KdfError(format!(
                "Parámetro p_cost de Argon2id fuera de rango seguro: {}",
                p_cost
            )));
        }

        let params = Params::new(m_cost, t_cost, p_cost, Some(KDF_OUTPUT_SIZE))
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
