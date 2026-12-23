//! Almacenamiento y carga segura de claves post-cuánticas y secretos del nodo
//! con cifrado opcional en reposo (`ROTS_KEY_PASSPHRASE`) mediante KDF BLAKE3-512 + AEAD Encrypt-then-MAC
//! y permisos estrictos de sistema de archivos (0600 Unix / DACL NTFS protegida en Windows).

use std::fs;
use std::path::Path;

use rand_core::{OsRng, RngCore};
use rots_crypto_hash::{hash512_with_domain, Blake3XofHasher};
use rots_crypto_pqc::{MlDsa87KeyPair, MlDsa87PublicKey, MlDsa87SecretKey};
use rots_storage::AtomicFile;
use zeroize::Zeroize;

const ENC_KEY_MAGIC: &[u8; 16] = b"ROTS-ENC-KEY-V1\0";
const ENC_KEY_MAGIC_V2: &[u8; 16] = b"ROTS-ENC-KEY-V2\0";
const DOMAIN_KEY_KDF: &[u8] = b"ROTS-NODE-KEY-KDF-V1";
const DOMAIN_KEY_STREAM: &[u8] = b"ROTS-NODE-KEY-STREAM-V1";
const DOMAIN_KEY_MAC: &[u8] = b"ROTS-NODE-KEY-MAC-V1";
const KDF_ROUNDS: u32 = 65_536;

/// KDF legado V1 (65.536 rondas BLAKE3-512) mantenido solo para descifrar archivos `ROTS-ENC-KEY-V1`.
fn derive_enc_and_mac_keys_v1(passphrase: &[u8], salt: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut seed_input = zeroize::Zeroizing::new(Vec::with_capacity(passphrase.len() + 32));
    seed_input.extend_from_slice(passphrase);
    seed_input.extend_from_slice(salt);
    let mut state = zeroize::Zeroizing::new(*hash512_with_domain(DOMAIN_KEY_KDF, &seed_input).as_bytes());
    drop(seed_input);
    for round in 0..KDF_ROUNDS {
        let mut buf = zeroize::Zeroizing::new([0u8; 68]);
        buf[0..64].copy_from_slice(&*state);
        buf[64..68].copy_from_slice(&round.to_le_bytes());
        let next = hash512_with_domain(DOMAIN_KEY_KDF, &*buf);
        state.copy_from_slice(next.as_bytes());
    }
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    enc_key.copy_from_slice(&state[0..32]);
    mac_key.copy_from_slice(&state[32..64]);
    (enc_key, mac_key)
}

/// KDF memory-hard V2 basado en Argon2id (64 MiB, t=3, p=1) — cierra ALTA-07.
fn derive_enc_and_mac_keys_v2(passphrase: &str, salt: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), String> {
    rots_wallet::kdf::ArgonKdf::derive_keys(passphrase, salt)
        .map_err(|e| format!("Error en KDF Argon2id de ClusterKeyManager: {e}"))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    // A-15 / R2-B06: Comparación en tiempo constante usando digests BLAKE3-256 + black_box
    let ha = rots_crypto_hash::hash256(a);
    let hb = rots_crypto_hash::hash256(b);
    let mut diff = 0u8;
    for (&x, &y) in ha.as_bytes().iter().zip(hb.as_bytes().iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0 && a.len() == b.len()
}

/// Gestor de claves criptográficas para validadores de clúster.
pub struct ClusterKeyManager;

impl ClusterKeyManager {
    /// Indica si un archivo de clave en disco está cifrado con `ROTS-ENC-KEY-V1` o `ROTS-ENC-KEY-V2`.
    pub fn is_encrypted_file(path: &Path) -> bool {
        let Ok(raw) = fs::read(path) else {
            return false;
        };
        raw.len() >= ENC_KEY_MAGIC.len()
            && (&raw[..ENC_KEY_MAGIC.len()] == ENC_KEY_MAGIC
                || &raw[..ENC_KEY_MAGIC_V2.len()] == ENC_KEY_MAGIC_V2)
    }

    /// Cifra bytes secretos en reposo si `ROTS_KEY_PASSPHRASE` está definida en el entorno
    /// (Encrypt-then-MAC BLAKE3-XOF + Argon2id 64 MiB memory-hard en formato `ROTS-ENC-KEY-V2`).
    pub fn seal_secret_bytes(plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let Ok(pass) = std::env::var("ROTS_KEY_PASSPHRASE") else {
            return Ok(plaintext.to_vec());
        };
        let pass = zeroize::Zeroizing::new(pass);
        if pass.is_empty() {
            return Ok(plaintext.to_vec());
        }
        let mut salt = [0u8; 32];
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);

        let (mut enc_key, mut mac_key) = derive_enc_and_mac_keys_v2(&pass, &salt)?;
        drop(pass);

        let mut xof = Blake3XofHasher::new_with_domain(DOMAIN_KEY_STREAM);
        xof.update(&enc_key);
        xof.update(&nonce);
        let mut keystream = vec![0u8; plaintext.len()];
        xof.finalize_xof(&mut keystream);
        enc_key.zeroize();

        let mut ciphertext = Vec::with_capacity(plaintext.len());
        for (p, k) in plaintext.iter().zip(keystream.iter()) {
            ciphertext.push(p ^ k);
        }
        keystream.zeroize();

        let mut mac_input = Vec::with_capacity(32 + 16 + 32 + 24 + ciphertext.len());
        mac_input.extend_from_slice(&mac_key);
        mac_input.extend_from_slice(ENC_KEY_MAGIC_V2);
        mac_input.extend_from_slice(&salt);
        mac_input.extend_from_slice(&nonce);
        mac_input.extend_from_slice(&ciphertext);
        let tag = hash512_with_domain(DOMAIN_KEY_MAC, &mac_input);
        mac_key.zeroize();
        mac_input.zeroize();

        let mut out = Vec::with_capacity(16 + 32 + 24 + ciphertext.len() + 64);
        out.extend_from_slice(ENC_KEY_MAGIC_V2);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(tag.as_bytes());
        Ok(out)
    }

    /// Descifra bytes secretos si llevan la cabecera `ROTS-ENC-KEY-V2` (Argon2id) o `ROTS-ENC-KEY-V1` (legado),
    /// o retorna los bytes sin modificar si es un archivo legado sin cifrar.
    pub fn open_secret_bytes(raw: &[u8]) -> Result<Vec<u8>, String> {
        let is_v2 = raw.len() >= 16 && &raw[0..16] == ENC_KEY_MAGIC_V2;
        let is_v1 = raw.len() >= 16 && &raw[0..16] == ENC_KEY_MAGIC;
        if !is_v2 && !is_v1 {
            return Ok(raw.to_vec());
        }
        if raw.len() < 16 + 32 + 24 + 64 {
            return Err("Archivo de clave cifrada truncado o corrupto".into());
        }
        let pass = zeroize::Zeroizing::new(std::env::var("ROTS_KEY_PASSPHRASE").map_err(|_| {
            "El archivo de clave está cifrado pero falta ROTS_KEY_PASSPHRASE".to_string()
        })?);
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&raw[16..48]);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&raw[48..72]);
        let ct_end = raw.len() - 64;
        let ciphertext = &raw[72..ct_end];
        let stored_tag = &raw[ct_end..];

        let (mut enc_key, mut mac_key) = if is_v2 {
            derive_enc_and_mac_keys_v2(&pass, &salt)?
        } else {
            derive_enc_and_mac_keys_v1(pass.as_bytes(), &salt)
        };
        drop(pass);

        let magic = if is_v2 { ENC_KEY_MAGIC_V2 } else { ENC_KEY_MAGIC };
        let mut mac_input = Vec::with_capacity(32 + 16 + 32 + 24 + ciphertext.len());
        mac_input.extend_from_slice(&mac_key);
        mac_input.extend_from_slice(magic);
        mac_input.extend_from_slice(&salt);
        mac_input.extend_from_slice(&nonce);
        mac_input.extend_from_slice(ciphertext);
        let expected_tag = hash512_with_domain(DOMAIN_KEY_MAC, &mac_input);
        mac_key.zeroize();
        mac_input.zeroize();

        if !ct_eq(expected_tag.as_bytes(), stored_tag) {
            enc_key.zeroize();
            return Err("Fallo de autenticación al descifrar clave (contraseña incorrecta o archivo alterado)".into());
        }

        let mut xof = Blake3XofHasher::new_with_domain(DOMAIN_KEY_STREAM);
        xof.update(&enc_key);
        xof.update(&nonce);
        let mut keystream = vec![0u8; ciphertext.len()];
        xof.finalize_xof(&mut keystream);
        enc_key.zeroize();

        let mut plaintext = Vec::with_capacity(ciphertext.len());
        for (c, k) in ciphertext.iter().zip(keystream.iter()) {
            plaintext.push(c ^ k);
        }
        keystream.zeroize();
        Ok(plaintext)
    }

    /// Guarda un par de claves en disco de forma atómica, con permisos restringidos (0600 Unix / DACL NTFS Windows)
    /// y cifrado en reposo si `ROTS_KEY_PASSPHRASE` está configurado.
    pub fn save_keypair(path: &Path, keypair: &MlDsa87KeyPair) -> Result<(), String> {
        let mut data = Vec::with_capacity(MlDsa87PublicKey::BYTE_SIZE + MlDsa87SecretKey::BYTE_SIZE);
        data.extend_from_slice(keypair.public_key().as_bytes());
        data.extend_from_slice(keypair.secret_key().as_bytes());

        let mut sealed = Self::seal_secret_bytes(&data)?;
        data.zeroize();

        let write_res = AtomicFile::write_atomic_restricted(path, &sealed)
            .map_err(|e| format!("Error al escribir clave de validador en {}: {}", path.display(), e));
        sealed.zeroize();
        write_res
    }

    /// Carga un par de claves desde disco (descifrando si está en formato `ROTS-ENC-KEY-V1`) limpiando buffers con `zeroize`.
    pub fn load_keypair(path: &Path) -> Result<MlDsa87KeyPair, String> {
        if !path.exists() {
            return Err(format!(
                "El archivo de clave de validador no existe: {}",
                path.display()
            ));
        }

        let mut raw = fs::read(path)
            .map_err(|e| format!("Error al leer clave {}: {}", path.display(), e))?;
        let mut data = Self::open_secret_bytes(&raw)?;
        raw.zeroize();

        let expected_len = MlDsa87PublicKey::BYTE_SIZE + MlDsa87SecretKey::BYTE_SIZE;
        if data.len() != expected_len {
            let len = data.len();
            data.zeroize();
            return Err(format!(
                "Longitud de clave inválida en {}: esperados {} bytes, encontrados {}",
                path.display(),
                expected_len,
                len
            ));
        }

        let pk_res = MlDsa87PublicKey::try_from_slice(&data[..MlDsa87PublicKey::BYTE_SIZE])
            .map_err(|e| format!("Error al deserializar clave pública de validador: {}", e));
        let sk_res = MlDsa87SecretKey::try_from_slice(&data[MlDsa87PublicKey::BYTE_SIZE..])
            .map_err(|e| format!("Error al deserializar clave privada de validador: {}", e));
        data.zeroize();

        let pk = pk_res?;
        let sk = sk_res?;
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
