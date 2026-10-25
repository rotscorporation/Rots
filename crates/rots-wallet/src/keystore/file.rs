//! Gestión y manipulación de archivos Keystore para billeteras ROTS.

use std::time::{SystemTime, UNIX_EPOCH};
use rand_core::{CryptoRng, RngCore};
use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_pqc::{
    Falcon1024KeyPair, HybridKeyPair, MlDsa87KeyPair,
};

use super::cipher::{decrypt_secret_key, encrypt_secret_key};
use super::format::{KeystoreData, KEYSTORE_NONCE_SIZE, KEYSTORE_VERSION_CURRENT};
use crate::account::UnlockedWallet;
use crate::error::WalletError;
use crate::kdf::{ArgonKdf, KDF_SALT_SIZE};
use crate::scheme::PqcScheme;

/// Archivo de billetera seguro con clave privada cifrada.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeystoreFile {
    data: KeystoreData,
}

impl KeystoreFile {
    /// Genera una nueva billetera post-cuántica y la cifra con la contraseña indicada utilizando Argon2id.
    pub fn create<R: RngCore + CryptoRng>(
        scheme: PqcScheme,
        password: &str,
        rng: &mut R,
    ) -> Result<(Self, UnlockedWallet), WalletError> {
        let (pk_bytes, sk_bytes) = match scheme {
            PqcScheme::MlDsa87 => {
                let kp = MlDsa87KeyPair::generate()
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                (kp.public_key().as_bytes().to_vec(), kp.secret_key().as_bytes().to_vec())
            }
            PqcScheme::Falcon1024 => {
                let kp = Falcon1024KeyPair::generate()
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                (kp.public_key().as_bytes().to_vec(), kp.secret_key().as_bytes().to_vec())
            }
            PqcScheme::Hybrid => {
                let kp = HybridKeyPair::generate()
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                let mut sk = Vec::with_capacity(4896 + kp.falcon_keypair().secret_key().as_bytes().len());
                sk.extend_from_slice(kp.mldsa_keypair().secret_key().as_bytes());
                sk.extend_from_slice(kp.falcon_keypair().secret_key().as_bytes());
                (kp.public_key().to_bytes(), sk)
            }
        };

        let address = hash512(&pk_bytes);

        let mut salt = [0u8; KDF_SALT_SIZE];
        rng.fill_bytes(&mut salt);

        let mut nonce = [0u8; KEYSTORE_NONCE_SIZE];
        rng.fill_bytes(&mut nonce);

        let (cipher_key, mac_key) = ArgonKdf::derive_keys(password, &salt)?;

        let (encrypted_sk, auth_tag) = encrypt_secret_key(
            &sk_bytes,
            &cipher_key,
            &mac_key,
            &nonce,
            scheme,
            &pk_bytes,
        );

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let data = KeystoreData {
            version: KEYSTORE_VERSION_CURRENT,
            scheme,
            created_at,
            salt,
            nonce,
            address,
            public_key: pk_bytes.clone(),
            auth_tag,
            encrypted_secret_key: encrypted_sk,
        };

        let unlocked = UnlockedWallet::new(scheme, address, pk_bytes, sk_bytes);

        Ok((Self { data }, unlocked))
    }

    /// Desbloquea la billetera verificando la contraseña mediante Argon2id y descifrando la clave privada en memoria.
    pub fn unlock(&self, password: &str) -> Result<UnlockedWallet, WalletError> {
        let (cipher_key, mac_key) = ArgonKdf::derive_keys(password, &self.data.salt)?;

        let sk_bytes = decrypt_secret_key(
            &self.data.encrypted_secret_key,
            &self.data.auth_tag,
            &cipher_key,
            &mac_key,
            &self.data.nonce,
            self.data.scheme,
            &self.data.public_key,
        )?;

        Ok(UnlockedWallet::new(
            self.data.scheme,
            self.data.address,
            self.data.public_key.clone(),
            sk_bytes,
        ))
    }

    /// Retorna la dirección ROTS pública de la cuenta (hash BLAKE3-512 de la clave pública).
    #[inline]
    pub fn address(&self) -> Hash512 {
        self.data.address
    }

    /// Retorna el esquema post-cuántico utilizado.
    #[inline]
    pub fn scheme(&self) -> PqcScheme {
        self.data.scheme
    }

    /// Retorna la fecha y hora de creación (timestamp Unix).
    #[inline]
    pub fn created_at(&self) -> u64 {
        self.data.created_at
    }

    /// Retorna los bytes de la clave pública.
    #[inline]
    pub fn public_key(&self) -> &[u8] {
        &self.data.public_key
    }

    /// Serializa el keystore a formato binario para persistencia en disco.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.data.to_bytes()
    }

    /// Carga y valida un archivo de keystore a partir de una secuencia de bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WalletError> {
        let data = KeystoreData::from_bytes(bytes)?;
        Ok(Self { data })
    }
}
