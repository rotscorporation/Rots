//! Direcciones Ocultas Post-Cuánticas (PQC Stealth Addresses) con ML-KEM-1024 (NIST FIPS 203).
//!
//! Implementa el protocolo de anonimato para el destinatario completamente inmune
//! a computadoras cuánticas (Algoritmo de Shor), con nivel 5 de seguridad post-cuántica:
//! - Encapsulamiento KEM sobre retículos (Module-LWE).
//! - Derivación determinista de clave de destino de un solo uso en la cadena.
//! - Cifrado simétrico autenticado de montos y factores de cegado.

use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::OsRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use rots_crypto_hash::{hash512_with_domain, Hash512};
use crate::error::PqcError;

/// Longitud de la clave pública ML-KEM-1024 (1568 bytes).
pub const ML_KEM_1024_PUBLIC_KEY_SIZE: usize = 1568;

/// Longitud de la clave privada ML-KEM-1024 (3168 bytes).
pub const ML_KEM_1024_SECRET_KEY_SIZE: usize = 3168;

/// Longitud del texto cifrado KEM ML-KEM-1024 (1568 bytes).
pub const ML_KEM_1024_CIPHERTEXT_SIZE: usize = 1568;

/// Longitud del secreto compartido derivado (32 bytes / 256 bits).
pub const SHARED_SECRET_SIZE: usize = 32;

/// Longitud del tag de autenticación para la carga útil cifrada (32 bytes).
pub const PAYLOAD_AUTH_TAG_SIZE: usize = 32;

/// Longitud total de la carga útil cifrada de una salida confidencial (16B monto + 32B rho + 32B tag = 80B).
pub const ENCRYPTED_PAYLOAD_SIZE: usize = 16 + 32 + PAYLOAD_AUTH_TAG_SIZE;

/// Dominios de separación criptográfica BLAKE3
pub const DOMAIN_PQC_STEALTH_KEY: &[u8] = b"ROTS-PQC-STEALTH-ONE-TIME-KEY-V2";
pub const DOMAIN_PQC_STEALTH_KEY_TAG: &str = "ROTS-PQC-STEALTH-KEY-TAG-V2";
pub const DOMAIN_PQC_AMOUNT_CIPHER: &str = "ROTS-PQC-AMOUNT-CIPHER-KDF-V1";
pub const DOMAIN_PQC_RHO: &str = "ROTS-PQC-RHO-DERIVATION-V1";
pub const DOMAIN_PQC_COMMITMENT: &[u8] = b"ROTS-PQC-COMMITMENT-BLAKE3-V1";

/// Par de claves para recepción post-cuántica ML-KEM-1024.
#[derive(Clone)]
pub struct PqcKemKeyPair {
    decaps_key: ml_kem_1024::DecapsKey,
    encaps_key: ml_kem_1024::EncapsKey,
}

impl PqcKemKeyPair {
    /// Genera un nuevo par de claves ML-KEM-1024 utilizando el generador seguro del sistema operativo.
    pub fn generate() -> Result<Self, PqcError> {
        let (encaps_key, decaps_key) = ml_kem_1024::KG::try_keygen_with_rng(&mut OsRng)
            .map_err(|e| PqcError::KeyGenerationError(format!("Fallo en keygen ML-KEM-1024: {:?}", e)))?;
        Ok(Self {
            decaps_key,
            encaps_key,
        })
    }

    /// Retorna los bytes serializados de la clave pública (1568 bytes).
    pub fn public_key_bytes(&self) -> [u8; ML_KEM_1024_PUBLIC_KEY_SIZE] {
        self.encaps_key.clone().into_bytes()
    }

    /// Retorna los bytes serializados de la clave privada (3168 bytes) protegidos con `Zeroizing` (B-02).
    pub fn secret_key_bytes(&self) -> zeroize::Zeroizing<[u8; ML_KEM_1024_SECRET_KEY_SIZE]> {
        zeroize::Zeroizing::new(self.decaps_key.clone().into_bytes())
    }

    /// Reconstruye el par de claves a partir de los bytes de la clave privada (3168 bytes).
    ///
    /// Según NIST FIPS 203 (Algoritmo 16), la clave privada decapsuladora contiene
    /// `dk = (dk_PKE || ek || H(ek) || z)`, donde `ek` (1568 bytes) comienza en el offset 1536.
    pub fn from_secret_key_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() != ML_KEM_1024_SECRET_KEY_SIZE {
            return Err(PqcError::InvalidSecretKeyLength {
                expected: ML_KEM_1024_SECRET_KEY_SIZE,
                found: bytes.len(),
            });
        }
        let mut fixed_bytes: [u8; ML_KEM_1024_SECRET_KEY_SIZE] = bytes
            .try_into()
            .map_err(|_| PqcError::DeserializationError("Error convirtiendo bytes de clave privada ML-KEM".into()))?;

        let decaps_res = ml_kem_1024::DecapsKey::try_from_bytes(fixed_bytes);
        let mut ek_bytes = [0u8; ML_KEM_1024_PUBLIC_KEY_SIZE];
        ek_bytes.copy_from_slice(&fixed_bytes[1536..3104]);
        fixed_bytes.zeroize();

        let decaps_key = decaps_res
            .map_err(|e| PqcError::DeserializationError(format!("Bytes de clave secreta ML-KEM inválidos: {:?}", e)))?;

        let encaps_key = ml_kem_1024::EncapsKey::try_from_bytes(ek_bytes)
            .map_err(|e| PqcError::DeserializationError(format!("Error extrayendo EncapsKey de DecapsKey: {:?}", e)))?;

        Ok(Self {
            decaps_key,
            encaps_key,
        })
    }
}

/// Dirección de recepción oculta post-cuántica (PQC Stealth Address).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PqcStealthAddress {
    /// Clave pública de encapsulamiento ML-KEM-1024 (1568 bytes).
    pub kem_public_key: Vec<u8>,
    /// Clave pública o hash de verificación de gasto (ML-DSA-87 o Falcon-1024).
    pub spend_public_key: Vec<u8>,
}

impl PqcStealthAddress {
    /// Crea una nueva dirección stealth post-cuántica a partir de sus componentes.
    pub fn new(kem_public_key: Vec<u8>, spend_public_key: Vec<u8>) -> Result<Self, PqcError> {
        if kem_public_key.len() != ML_KEM_1024_PUBLIC_KEY_SIZE {
            return Err(PqcError::InvalidPublicKeyLength {
                expected: ML_KEM_1024_PUBLIC_KEY_SIZE,
                found: kem_public_key.len(),
            });
        }
        if spend_public_key.is_empty() || spend_public_key.len() > 8_192 {
            return Err(PqcError::DeserializationError(
                "Longitud de spend_public_key inválida en PqcStealthAddress".into(),
            ));
        }
        Ok(Self {
            kem_public_key,
            spend_public_key,
        })
    }

    /// Serializa la dirección en formato binario canónico.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(4 + self.kem_public_key.len() + 4 + self.spend_public_key.len());
        bytes.extend_from_slice(&(self.kem_public_key.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&self.kem_public_key);
        bytes.extend_from_slice(&(self.spend_public_key.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&self.spend_public_key);
        bytes
    }

    /// Deserializa la dirección desde bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() < 8 {
            return Err(PqcError::DeserializationError("Buffer insuficiente para PqcStealthAddress".into()));
        }
        let mut offset = 0;
        let kem_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;

        if kem_len != ML_KEM_1024_PUBLIC_KEY_SIZE {
            return Err(PqcError::InvalidPublicKeyLength {
                expected: ML_KEM_1024_PUBLIC_KEY_SIZE,
                found: kem_len,
            });
        }

        let kem_end = offset
            .checked_add(kem_len)
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| PqcError::DeserializationError("Desbordamiento de longitud en PqcStealthAddress".into()))?;
        if bytes.len() < kem_end {
            return Err(PqcError::DeserializationError("Datos truncados en PqcStealthAddress".into()));
        }
        let kem_public_key = bytes[offset..offset + kem_len].to_vec();
        offset += kem_len;

        let spend_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;

        if spend_len == 0 || spend_len > 8_192 {
            return Err(PqcError::DeserializationError(
                "Longitud de spend_public_key inválida en PqcStealthAddress".into(),
            ));
        }

        let spend_end = offset
            .checked_add(spend_len)
            .ok_or_else(|| PqcError::DeserializationError("Desbordamiento de longitud en PqcStealthAddress".into()))?;
        if bytes.len() < spend_end {
            return Err(PqcError::DeserializationError("Datos de spend key truncados en PqcStealthAddress".into()));
        }
        if bytes.len() != spend_end {
            return Err(PqcError::DeserializationError("Bytes residuales espurios en PqcStealthAddress".into()));
        }
        let spend_public_key = bytes[offset..spend_end].to_vec();

        Self::new(kem_public_key, spend_public_key)
    }
}

/// Resultado de la encapsulación post-cuántica ML-KEM-1024.
pub struct PqcEncapsulationResult {
    /// Texto cifrado encapsulado (1568 bytes).
    pub ciphertext: [u8; ML_KEM_1024_CIPHERTEXT_SIZE],
    /// Secreto compartido de 256 bits derivado.
    pub shared_secret: [u8; SHARED_SECRET_SIZE],
}

impl Drop for PqcEncapsulationResult {
    fn drop(&mut self) {
        self.shared_secret.zeroize();
    }
}

/// Encapsula un secreto compartido post-cuántico para una clave pública ML-KEM-1024.
pub fn encaps_stealth(recipient_kem_pk: &[u8]) -> Result<PqcEncapsulationResult, PqcError> {
    if recipient_kem_pk.len() != ML_KEM_1024_PUBLIC_KEY_SIZE {
        return Err(PqcError::InvalidPublicKeyLength {
            expected: ML_KEM_1024_PUBLIC_KEY_SIZE,
            found: recipient_kem_pk.len(),
        });
    }

    let fixed_pk: [u8; ML_KEM_1024_PUBLIC_KEY_SIZE] = recipient_kem_pk
        .try_into()
        .map_err(|_| PqcError::DeserializationError("Conversión de clave pública ML-KEM fallida".into()))?;

    let encaps_key = ml_kem_1024::EncapsKey::try_from_bytes(fixed_pk)
        .map_err(|e| PqcError::DeserializationError(format!("Error cargando EncapsKey: {:?}", e)))?;

    let (shared_secret, ct) = encaps_key
        .try_encaps_with_rng(&mut OsRng)
        .map_err(|e| PqcError::EncapsulationError(format!("Fallo en try_encaps: {:?}", e)))?;

    let ct_bytes = ct.into_bytes();
    let secret_bytes = shared_secret.into_bytes();

    Ok(PqcEncapsulationResult {
        ciphertext: ct_bytes,
        shared_secret: secret_bytes,
    })
}

/// Desencapsula el secreto compartido utilizando la clave privada ML-KEM-1024 del receptor (RAII Zeroizing, AUD9-B01).
pub fn decaps_stealth(
    recipient_kem_sk: &[u8],
    ciphertext: &[u8],
) -> Result<zeroize::Zeroizing<[u8; SHARED_SECRET_SIZE]>, PqcError> {
    if recipient_kem_sk.len() != ML_KEM_1024_SECRET_KEY_SIZE {
        return Err(PqcError::InvalidSecretKeyLength {
            expected: ML_KEM_1024_SECRET_KEY_SIZE,
            found: recipient_kem_sk.len(),
        });
    }

    if ciphertext.len() != ML_KEM_1024_CIPHERTEXT_SIZE {
        return Err(PqcError::InvalidCiphertextLength {
            expected: ML_KEM_1024_CIPHERTEXT_SIZE,
            found: ciphertext.len(),
        });
    }

    let mut fixed_sk: [u8; ML_KEM_1024_SECRET_KEY_SIZE] = recipient_kem_sk
        .try_into()
        .map_err(|_| PqcError::DeserializationError("Error convirtiendo clave privada ML-KEM".into()))?;

    let fixed_ct: [u8; ML_KEM_1024_CIPHERTEXT_SIZE] = ciphertext
        .try_into()
        .map_err(|_| PqcError::DeserializationError("Error convirtiendo ciphertext ML-KEM".into()))?;

    let decaps_res = ml_kem_1024::DecapsKey::try_from_bytes(fixed_sk);
    fixed_sk.zeroize();
    let decaps_key = decaps_res
        .map_err(|e| PqcError::DeserializationError(format!("Error cargando DecapsKey: {:?}", e)))?;

    let ct_obj = ml_kem_1024::CipherText::try_from_bytes(fixed_ct)
        .map_err(|e| PqcError::DeserializationError(format!("Error parseando ciphertext: {:?}", e)))?;

    let shared_secret = decaps_key
        .try_decaps(&ct_obj)
        .map_err(|e| PqcError::DecapsulationError(format!("Error decapsulando ML-KEM: {:?}", e)))?;

    Ok(zeroize::Zeroizing::new(shared_secret.into_bytes()))
}

/// Deriva la etiqueta de vinculación unidireccional `key_tag` independiente de `cipher_key` y `rho`.
/// Permite al receptor demostrar propiedad de `one_time_key` al gastar sin revelar `shared_secret`,
/// el monto cifrado ni el factor de cegado `rho`.
pub fn derive_stealth_key_tag(
    shared_secret: &[u8; SHARED_SECRET_SIZE],
    output_index: u32,
) -> [u8; 32] {
    let mut material = [0u8; SHARED_SECRET_SIZE + 4];
    material[0..SHARED_SECRET_SIZE].copy_from_slice(shared_secret);
    material[SHARED_SECRET_SIZE..].copy_from_slice(&output_index.to_le_bytes());
    let tag = blake3::derive_key(DOMAIN_PQC_STEALTH_KEY_TAG, &material);
    material.zeroize();
    tag
}

/// Deriva `P_stealth` a partir de `key_tag`, `spend_public_key` y `output_index`.
pub fn derive_stealth_one_time_key_from_tag(
    key_tag: &[u8; 32],
    spend_public_key: &[u8],
    output_index: u32,
) -> Hash512 {
    let mut data = Vec::with_capacity(32 + spend_public_key.len() + 4);
    data.extend_from_slice(key_tag);
    data.extend_from_slice(spend_public_key);
    data.extend_from_slice(&output_index.to_le_bytes());
    hash512_with_domain(DOMAIN_PQC_STEALTH_KEY, &data)
}

/// Deriva la clave de destino pública de un solo uso en la cadena (One-Time Stealth Output Key).
pub fn derive_stealth_one_time_key(
    shared_secret: &[u8; SHARED_SECRET_SIZE],
    spend_public_key: &[u8],
    output_index: u32,
) -> Hash512 {
    let mut key_tag = derive_stealth_key_tag(shared_secret, output_index);
    let out = derive_stealth_one_time_key_from_tag(&key_tag, spend_public_key, output_index);
    key_tag.zeroize();
    out
}

/// Deriva la clave simétrica para cifrar el monto y factor de cegado con diversificador de salida (RAII Zeroizing, AUD9-B01).
pub fn derive_stealth_amount_cipher_key(
    shared_secret: &[u8; SHARED_SECRET_SIZE],
    output_index: u32,
) -> zeroize::Zeroizing<[u8; 32]> {
    let mut material = [0u8; SHARED_SECRET_SIZE + 4];
    material[0..SHARED_SECRET_SIZE].copy_from_slice(shared_secret);
    material[SHARED_SECRET_SIZE..].copy_from_slice(&output_index.to_le_bytes());
    let key = blake3::derive_key(DOMAIN_PQC_AMOUNT_CIPHER, &material);
    material.zeroize();
    zeroize::Zeroizing::new(key)
}

/// Deriva el factor de cegado / trampa $\rho$ post-cuántico (RAII Zeroizing, AUD9-B01).
pub fn derive_stealth_rho(
    shared_secret: &[u8; SHARED_SECRET_SIZE],
    output_index: u32,
) -> zeroize::Zeroizing<[u8; 32]> {
    let mut data = [0u8; SHARED_SECRET_SIZE + 4];
    data[0..SHARED_SECRET_SIZE].copy_from_slice(shared_secret);
    data[SHARED_SECRET_SIZE..].copy_from_slice(&output_index.to_le_bytes());
    let mut hasher = blake3::Hasher::new_derive_key(DOMAIN_PQC_RHO);
    hasher.update(&data);
    data.zeroize();
    let mut rho = zeroize::Zeroizing::new([0u8; 32]);
    hasher.finalize_xof().fill(&mut *rho);
    rho
}

/// Calcula el compromiso de salida post-cuántico incondicional:
///
/// \[
/// C = \text{BLAKE3-512}(v \parallel P_{stealth} \parallel \rho)
/// \]
pub fn compute_pqc_commitment(amount: u128, one_time_key: &Hash512, rho: &[u8; 32]) -> Hash512 {
    let mut data = Vec::with_capacity(16 + 64 + 32);
    data.extend_from_slice(&amount.to_le_bytes());
    data.extend_from_slice(one_time_key.as_bytes());
    data.extend_from_slice(rho);
    let out = hash512_with_domain(DOMAIN_PQC_COMMITMENT, &data);
    data.zeroize();
    out
}

/// Cifra simétricamente la carga útil confidencial (monto de 16 bytes y $\rho$ de 32 bytes)
/// con autenticación MAC resistente a manipulaciones cuánticas y diversidad estricta por `output_index`.
pub fn encrypt_stealth_payload(
    cipher_key: &[u8; 32],
    amount: u128,
    rho: &[u8; 32],
    output_index: u32,
) -> Vec<u8> {
    let mut plaintext = [0u8; 48];
    plaintext[0..16].copy_from_slice(&amount.to_le_bytes());
    plaintext[16..48].copy_from_slice(rho);

    // 1. Cifrado simétrico de flujo XOF con diversificación por índice de salida
    let mut xof = blake3::Hasher::new_keyed(cipher_key);
    xof.update(b"ROTS_PQC_STREAM_CIPHER");
    xof.update(&output_index.to_le_bytes());
    let mut reader = xof.finalize_xof();

    let mut keystream = [0u8; 48];
    reader.fill(&mut keystream);

    let mut ciphertext = [0u8; 48];
    for i in 0..48 {
        ciphertext[i] = plaintext[i] ^ keystream[i];
    }
    plaintext.zeroize();
    keystream.zeroize();

    // 2. Autenticación MAC de 32 bytes ligada al índice de salida y al ciphertext
    let mut mac_hasher = blake3::Hasher::new_keyed(cipher_key);
    mac_hasher.update(b"ROTS_PQC_PAYLOAD_MAC");
    mac_hasher.update(&output_index.to_le_bytes());
    mac_hasher.update(&ciphertext);
    let mut auth_tag = [0u8; PAYLOAD_AUTH_TAG_SIZE];
    mac_hasher.finalize_xof().fill(&mut auth_tag);

    // Salida: [48 bytes ciphertext][32 bytes auth_tag] = 80 bytes
    let mut payload = Vec::with_capacity(ENCRYPTED_PAYLOAD_SIZE);
    payload.extend_from_slice(&ciphertext);
    payload.extend_from_slice(&auth_tag);
    payload
}

/// Descifra y valida en tiempo constante la carga útil confidencial stealth con diversidad de `output_index`.
pub fn decrypt_stealth_payload(
    cipher_key: &[u8; 32],
    payload: &[u8],
    output_index: u32,
) -> Result<(u128, zeroize::Zeroizing<[u8; 32]>), PqcError> {
    if payload.len() != ENCRYPTED_PAYLOAD_SIZE {
        return Err(PqcError::PayloadDecryptionError(format!(
            "Longitud de carga útil inválida: se esperaban {} bytes, se encontraron {}",
            ENCRYPTED_PAYLOAD_SIZE,
            payload.len()
        )));
    }

    let ciphertext = &payload[0..48];
    let tag = &payload[48..80];

    // 1. Verificación de MAC en tiempo constante ligada a output_index
    let mut mac_hasher = blake3::Hasher::new_keyed(cipher_key);
    mac_hasher.update(b"ROTS_PQC_PAYLOAD_MAC");
    mac_hasher.update(&output_index.to_le_bytes());
    mac_hasher.update(ciphertext);
    let mut expected_tag = [0u8; PAYLOAD_AUTH_TAG_SIZE];
    mac_hasher.finalize_xof().fill(&mut expected_tag);

    if ConstantTimeEq::ct_eq(tag, &expected_tag[..]).unwrap_u8() != 1 {
        return Err(PqcError::PayloadDecryptionError("Fallo de autenticación MAC en carga útil stealth".into()));
    }

    // 2. Descifrado de keystream con diversificación por índice de salida
    let mut xof = blake3::Hasher::new_keyed(cipher_key);
    xof.update(b"ROTS_PQC_STREAM_CIPHER");
    xof.update(&output_index.to_le_bytes());
    let mut reader = xof.finalize_xof();

    let mut keystream = [0u8; 48];
    reader.fill(&mut keystream);

    let mut plaintext = [0u8; 48];
    for i in 0..48 {
        plaintext[i] = ciphertext[i] ^ keystream[i];
    }

    let amount = u128::from_le_bytes(plaintext[0..16].try_into().unwrap());
    let mut rho = zeroize::Zeroizing::new([0u8; 32]);
    rho.copy_from_slice(&plaintext[16..48]);

    plaintext.zeroize();
    keystream.zeroize();

    Ok((amount, rho))
}
