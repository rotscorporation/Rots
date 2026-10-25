//! Cifrado y descifrado simétrico autenticado para proteger la clave privada en disco.

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::WalletError;
use crate::keystore::format::KEYSTORE_AUTH_TAG_SIZE;
use crate::scheme::PqcScheme;

/// Contexto de separación de dominios para el cifrado de la billetera.
pub const DOMAIN_WALLET_CIPHER: &[u8] = b"ROTS-WALLET-CIPHERSTREAM-V1";

/// Contexto de separación de dominios para el tag de autenticación MAC de la billetera.
pub const DOMAIN_WALLET_MAC: &[u8] = b"ROTS-WALLET-MAC-V1";

/// Cifra la clave privada y genera un tag de autenticación en tiempo constante.
///
/// Utiliza BLAKE3 en modo extendible (XOF) inicializado con la `cipher_key` de 32 bytes derivada por Argon2id.
/// Esto permite generar un flujo de cifrado (keystream) continuo y seguro de cualquier longitud requerida
/// para cifrar de forma simétrica claves Falcon-1024 (~1281 bytes), ML-DSA-87 (4896 bytes) e Híbridas.
pub fn encrypt_secret_key(
    secret_key: &[u8],
    cipher_key: &[u8; 32],
    mac_key: &[u8; 32],
    nonce: &[u8; 32],
    scheme: PqcScheme,
    public_key: &[u8],
) -> (Vec<u8>, [u8; KEYSTORE_AUTH_TAG_SIZE]) {
    // 1. Generar flujo de cifrado (keystream) con BLAKE3 en modo con clave
    let mut xof = blake3::Hasher::new_keyed(cipher_key);
    xof.update(DOMAIN_WALLET_CIPHER);
    xof.update(&[scheme.as_u8()]);
    xof.update(nonce);
    let mut reader = xof.finalize_xof();

    let mut keystream = vec![0u8; secret_key.len()];
    reader.fill(&mut keystream);

    let mut encrypted_secret_key = vec![0u8; secret_key.len()];
    for i in 0..secret_key.len() {
        encrypted_secret_key[i] = secret_key[i] ^ keystream[i];
    }
    keystream.zeroize();

    // 2. Generar tag de autenticación MAC de 64 bytes
    let mut mac_hasher = blake3::Hasher::new_keyed(mac_key);
    mac_hasher.update(DOMAIN_WALLET_MAC);
    mac_hasher.update(&[scheme.as_u8()]);
    mac_hasher.update(nonce);
    mac_hasher.update(public_key);
    mac_hasher.update(&encrypted_secret_key);
    let mut mac_reader = mac_hasher.finalize_xof();

    let mut auth_tag = [0u8; KEYSTORE_AUTH_TAG_SIZE];
    mac_reader.fill(&mut auth_tag);

    (encrypted_secret_key, auth_tag)
}

/// Descifra la clave privada verificando primero la autenticidad e integridad de la contraseña en tiempo constante.
pub fn decrypt_secret_key(
    encrypted_secret_key: &[u8],
    expected_tag: &[u8; KEYSTORE_AUTH_TAG_SIZE],
    cipher_key: &[u8; 32],
    mac_key: &[u8; 32],
    nonce: &[u8; 32],
    scheme: PqcScheme,
    public_key: &[u8],
) -> Result<Vec<u8>, WalletError> {
    // 1. Verificar MAC en tiempo constante
    let mut mac_hasher = blake3::Hasher::new_keyed(mac_key);
    mac_hasher.update(DOMAIN_WALLET_MAC);
    mac_hasher.update(&[scheme.as_u8()]);
    mac_hasher.update(nonce);
    mac_hasher.update(public_key);
    mac_hasher.update(encrypted_secret_key);
    let mut mac_reader = mac_hasher.finalize_xof();

    let mut computed_tag = [0u8; KEYSTORE_AUTH_TAG_SIZE];
    mac_reader.fill(&mut computed_tag);

    if expected_tag.ct_eq(&computed_tag).unwrap_u8() != 1 {
        return Err(WalletError::InvalidPassword);
    }

    // 2. Descifrar el flujo de bytes
    let mut xof = blake3::Hasher::new_keyed(cipher_key);
    xof.update(DOMAIN_WALLET_CIPHER);
    xof.update(&[scheme.as_u8()]);
    xof.update(nonce);
    let mut reader = xof.finalize_xof();

    let mut keystream = vec![0u8; encrypted_secret_key.len()];
    reader.fill(&mut keystream);

    let mut secret_key = vec![0u8; encrypted_secret_key.len()];
    for i in 0..encrypted_secret_key.len() {
        secret_key[i] = encrypted_secret_key[i] ^ keystream[i];
    }
    keystream.zeroize();

    Ok(secret_key)
}
