//! Cifrado por umbral híbrido post-cuántico (ML-KEM-1024 + Ristretto255 ElGamal).
//!
//! Garantiza seguridad IND-CCA2 resistente a computación cuántica:
//! Incluso si un adversario cuántico ejecuta el algoritmo de Shor y rompe el logaritmo
//! discreto en Ristretto255, la confidencialidad de la transacción en la mempool
//! permanece 100% protegida por el estándar NIST FIPS 203 (ML-KEM-1024) basado en retículos.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, SerDes};
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;

use crate::error::ThresholdError;

/// Contexto de derivación de claves para el esquema híbrido post-cuántico.
pub const KDF_CONTEXT_PQC_HYBRID: &str = "ROTS-PQC-HYBRID-THRESHOLD-KDF-V1";

/// Longitud de la clave pública efímera Ristretto255 (32 bytes).
pub const EPHEMERAL_PUBKEY_SIZE: usize = 32;

/// Longitud del tag de autenticación MAC BLAKE3-512 (64 bytes).
pub const AUTH_TAG_SIZE: usize = 64;

/// Texto cifrado híbrido post-cuántico para transacciones de la mempool a ciegas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqcHybridThresholdCiphertext {
    /// Clave efímera pública clásica $R = r \cdot G$ (32 bytes).
    pub ephemeral_pubkey: [u8; EPHEMERAL_PUBKEY_SIZE],
    /// Texto cifrado encapsulado post-cuántico ML-KEM-1024 (1568 bytes).
    pub pqc_ciphertext: Vec<u8>,
    /// Tag de autenticación MAC BLAKE3-512 (64 bytes).
    pub auth_tag: [u8; AUTH_TAG_SIZE],
    /// Carga útil cifrada simétricamente.
    pub ciphertext: Vec<u8>,
}

impl PqcHybridThresholdCiphertext {
    /// Serializa el texto cifrado a formato binario:
    /// [32B R][4B pqc_ct_len][pqc_ct_bytes][64B auth_tag][ciphertext]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            EPHEMERAL_PUBKEY_SIZE + 4 + self.pqc_ciphertext.len() + AUTH_TAG_SIZE + self.ciphertext.len(),
        );
        buf.extend_from_slice(&self.ephemeral_pubkey);
        buf.extend_from_slice(&(self.pqc_ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.pqc_ciphertext);
        buf.extend_from_slice(&self.auth_tag);
        buf.extend_from_slice(&self.ciphertext);
        buf
    }

    /// Deserializa el texto cifrado a partir de bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ThresholdError> {
        let min_len = EPHEMERAL_PUBKEY_SIZE + 4 + AUTH_TAG_SIZE;
        if bytes.len() < min_len {
            return Err(ThresholdError::Serialization(
                "Longitud insuficiente para PqcHybridThresholdCiphertext".into(),
            ));
        }

        let mut offset = 0;
        let mut ephemeral_pubkey = [0u8; EPHEMERAL_PUBKEY_SIZE];
        ephemeral_pubkey.copy_from_slice(&bytes[offset..offset + EPHEMERAL_PUBKEY_SIZE]);
        offset += EPHEMERAL_PUBKEY_SIZE;

        let pqc_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;

        if bytes.len() < offset + pqc_len + AUTH_TAG_SIZE {
            return Err(ThresholdError::Serialization(
                "Pqc ciphertext truncado en PqcHybridThresholdCiphertext".into(),
            ));
        }

        let pqc_ciphertext = bytes[offset..offset + pqc_len].to_vec();
        offset += pqc_len;

        let mut auth_tag = [0u8; AUTH_TAG_SIZE];
        auth_tag.copy_from_slice(&bytes[offset..offset + AUTH_TAG_SIZE]);
        offset += AUTH_TAG_SIZE;

        let ciphertext = bytes[offset..].to_vec();

        Ok(Self {
            ephemeral_pubkey,
            pqc_ciphertext,
            auth_tag,
            ciphertext,
        })
    }
}

/// Cifrador híbrido post-cuántico.
pub struct PqcHybridThresholdEncryptor;

impl PqcHybridThresholdEncryptor {
    /// Cifra un payload combinando el umbral clásico (Ristretto255) y la encapsulación post-cuántica (ML-KEM-1024).
    pub fn encrypt<R: RngCore + CryptoRng>(
        master_public_key: &RistrettoPoint,
        pqc_encaps_key: &ml_kem_1024::EncapsKey,
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<PqcHybridThresholdCiphertext, ThresholdError> {
        // 1. Componente Clásico de Umbral: r * G y r * Y
        let r = Scalar::random(rng);
        let ephemeral_point = r * RISTRETTO_BASEPOINT_POINT;
        let ephemeral_bytes = ephemeral_point.compress().to_bytes();

        let shared_classic_point = r * master_public_key;
        let shared_classic_bytes = shared_classic_point.compress().to_bytes();

        // 2. Componente Post-Cuántica: Encapsulación ML-KEM-1024 (NIST FIPS 203)
        let (shared_pqc_secret, pqc_ct) = pqc_encaps_key
            .try_encaps_with_rng(rng)
            .map_err(|e| ThresholdError::Serialization(format!("Fallo en encapsulación ML-KEM: {:?}", e)))?;

        let pqc_ct_bytes = pqc_ct.into_bytes().to_vec();

        // 3. KDF Híbrida: K = BLAKE3-KDF(context, shared_classic || shared_pqc)
        // Si Shor rompe shared_classic, shared_pqc sigue protegiendo con 256 bits de seguridad cuántica.
        let mut kdf_input = Vec::with_capacity(32 + 32);
        kdf_input.extend_from_slice(&shared_classic_bytes);
        kdf_input.extend_from_slice(&shared_pqc_secret.into_bytes());

        let symmetric_key = blake3::derive_key(KDF_CONTEXT_PQC_HYBRID, &kdf_input);

        // 4. Generación de keystream y cifrado simétrico
        let mut xof = blake3::Hasher::new_keyed(&symmetric_key);
        xof.update(b"PQC_HYBRID_CIPHERSTREAM");
        xof.update(&ephemeral_bytes);
        xof.update(&pqc_ct_bytes);
        let mut reader = xof.finalize_xof();

        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut keystream = vec![0u8; plaintext.len()];
        reader.fill(&mut keystream);

        for i in 0..plaintext.len() {
            ciphertext[i] = plaintext[i] ^ keystream[i];
        }

        // 5. Autenticación MAC de 64 bytes
        let mut mac_hasher = blake3::Hasher::new_keyed(&symmetric_key);
        mac_hasher.update(b"PQC_HYBRID_AUTH_TAG");
        mac_hasher.update(&ephemeral_bytes);
        mac_hasher.update(&pqc_ct_bytes);
        mac_hasher.update(&ciphertext);
        let mut mac_reader = mac_hasher.finalize_xof();

        let mut auth_tag = [0u8; AUTH_TAG_SIZE];
        mac_reader.fill(&mut auth_tag);

        Ok(PqcHybridThresholdCiphertext {
            ephemeral_pubkey: ephemeral_bytes,
            pqc_ciphertext: pqc_ct_bytes,
            auth_tag,
            ciphertext,
        })
    }

    /// Descifra el texto cifrado híbrido utilizando el secreto compartido clásico reconstruido por el comité
    /// y la clave de decapsulación post-cuántica ML-KEM-1024.
    pub fn decrypt(
        ciphertext: &PqcHybridThresholdCiphertext,
        shared_classic_point: &RistrettoPoint,
        pqc_decaps_key: &ml_kem_1024::DecapsKey,
    ) -> Result<Vec<u8>, ThresholdError> {
        let shared_classic_bytes = shared_classic_point.compress().to_bytes();

        // 1. Decapsulación post-cuántica ML-KEM-1024
        let pqc_ct_fixed: [u8; 1568] = ciphertext
            .pqc_ciphertext
            .as_slice()
            .try_into()
            .map_err(|_| ThresholdError::Serialization("Tamaño de texto cifrado ML-KEM inválido (esperado 1568 bytes)".into()))?;

        let ct_obj = ml_kem_1024::CipherText::try_from_bytes(pqc_ct_fixed)
            .map_err(|e| ThresholdError::Serialization(format!("Error al parsear ML-KEM ct: {:?}", e)))?;

        let shared_pqc_secret = pqc_decaps_key
            .try_decaps(&ct_obj)
            .map_err(|e| ThresholdError::Serialization(format!("Fallo en decapsulación ML-KEM: {:?}", e)))?;

        // 2. KDF Híbrida idéntica al cifrador
        let mut kdf_input = Vec::with_capacity(32 + 32);
        kdf_input.extend_from_slice(&shared_classic_bytes);
        kdf_input.extend_from_slice(&shared_pqc_secret.into_bytes());

        let symmetric_key = blake3::derive_key(KDF_CONTEXT_PQC_HYBRID, &kdf_input);

        // 3. Verificación de integridad MAC en tiempo constante
        let mut mac_hasher = blake3::Hasher::new_keyed(&symmetric_key);
        mac_hasher.update(b"PQC_HYBRID_AUTH_TAG");
        mac_hasher.update(&ciphertext.ephemeral_pubkey);
        mac_hasher.update(&ciphertext.pqc_ciphertext);
        mac_hasher.update(&ciphertext.ciphertext);
        let mut mac_reader = mac_hasher.finalize_xof();

        let mut expected_tag = [0u8; AUTH_TAG_SIZE];
        mac_reader.fill(&mut expected_tag);

        if ciphertext.auth_tag.ct_eq(&expected_tag).unwrap_u8() != 1 {
            return Err(ThresholdError::AuthenticationTagMismatch);
        }

        // 4. Descifrado simétrico
        let mut xof = blake3::Hasher::new_keyed(&symmetric_key);
        xof.update(b"PQC_HYBRID_CIPHERSTREAM");
        xof.update(&ciphertext.ephemeral_pubkey);
        xof.update(&ciphertext.pqc_ciphertext);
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
