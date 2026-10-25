//! Cifrador por umbral para proteger las transacciones de la mempool contra MEV y censura.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;

use super::ciphertext::ThresholdCiphertext;
use crate::error::ThresholdError;

/// Contexto de derivación de claves KDF estricto para cifrado por umbral.
pub const KDF_CONTEXT_THRESHOLD: &str = "ROTS-THRESHOLD-KDF-V1";

/// Cifrador y descifrador simétrico autenticado basado en BLAKE3-XOF keyed.
pub struct ThresholdEncryptor;

impl ThresholdEncryptor {
    /// Cifra un payload arbitrario bajo la clave pública maestra de umbral $Y$:
    ///
    /// 1. Selecciona un escalar efímero aleatorio $r \in \mathbb{F}_q$.
    /// 2. Calcula la clave pública efímera $R = r \cdot G$.
    /// 3. Calcula el secreto compartido de Diffie-Hellman $S = r \cdot Y$.
    /// 4. Deriva la clave simétrica $K = \text{KDF}(S)$.
    /// 5. Cifra y autentica el payload con BLAKE3-XOF.
    pub fn encrypt<R: RngCore + CryptoRng>(
        master_public_key: &RistrettoPoint,
        plaintext: &[u8],
        rng: &mut R,
    ) -> ThresholdCiphertext {
        let r = Scalar::random(rng);
        let ephemeral_point = r * RISTRETTO_BASEPOINT_POINT;
        let ephemeral_bytes = ephemeral_point.compress().to_bytes();

        let shared_secret_point = r * master_public_key;
        let shared_bytes = shared_secret_point.compress().to_bytes();

        let symmetric_key = blake3::derive_key(KDF_CONTEXT_THRESHOLD, &shared_bytes);

        // Generar flujo de cifrado (keystream)
        let mut xof = blake3::Hasher::new_keyed(&symmetric_key);
        xof.update(b"CIPHERSTREAM");
        xof.update(&ephemeral_bytes);
        let mut reader = xof.finalize_xof();

        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut keystream = vec![0u8; plaintext.len()];
        reader.fill(&mut keystream);

        for i in 0..plaintext.len() {
            ciphertext[i] = plaintext[i] ^ keystream[i];
        }

        // Generar tag de autenticación MAC de 64 bytes
        let mut mac_hasher = blake3::Hasher::new_keyed(&symmetric_key);
        mac_hasher.update(b"AUTHENTICATION_TAG");
        mac_hasher.update(&ephemeral_bytes);
        mac_hasher.update(&ciphertext);
        let mut mac_reader = mac_hasher.finalize_xof();

        let mut auth_tag = [0u8; 64];
        mac_reader.fill(&mut auth_tag);

        ThresholdCiphertext {
            ephemeral_pubkey: ephemeral_bytes,
            auth_tag,
            ciphertext,
        }
    }

    /// Descifra el texto cifrado utilizando el punto de secreto compartido $S = a_0 \cdot R$ reconstruido por el comité.
    pub fn decrypt_with_shared_secret(
        ciphertext: &ThresholdCiphertext,
        shared_secret_point: &RistrettoPoint,
    ) -> Result<Vec<u8>, ThresholdError> {
        let shared_bytes = shared_secret_point.compress().to_bytes();
        let symmetric_key = blake3::derive_key(KDF_CONTEXT_THRESHOLD, &shared_bytes);

        // Verificar el tag de autenticación MAC en tiempo constante
        let mut mac_hasher = blake3::Hasher::new_keyed(&symmetric_key);
        mac_hasher.update(b"AUTHENTICATION_TAG");
        mac_hasher.update(&ciphertext.ephemeral_pubkey);
        mac_hasher.update(&ciphertext.ciphertext);
        let mut mac_reader = mac_hasher.finalize_xof();

        let mut expected_tag = [0u8; 64];
        mac_reader.fill(&mut expected_tag);

        if ciphertext.auth_tag.ct_eq(&expected_tag).unwrap_u8() != 1 {
            return Err(ThresholdError::AuthenticationTagMismatch);
        }

        // Descifrar con el flujo simétrico
        let mut xof = blake3::Hasher::new_keyed(&symmetric_key);
        xof.update(b"CIPHERSTREAM");
        xof.update(&ciphertext.ephemeral_pubkey);
        let mut reader = xof.finalize_xof();

        let mut keystream = vec![0u8; ciphertext.ciphertext.len()];
        reader.fill(&mut keystream);

        let mut plaintext = vec![0u8; ciphertext.ciphertext.len()];
        for i in 0..ciphertext.ciphertext.len() {
            plaintext[i] = ciphertext.ciphertext[i] ^ keystream[i];
        }

        Ok(plaintext)
    }
}
