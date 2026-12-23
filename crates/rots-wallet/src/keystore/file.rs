//! Gestión y manipulación de archivos Keystore para billeteras ROTS.

use std::time::{SystemTime, UNIX_EPOCH};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;
use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_pqc::{
    Falcon1024KeyPair, HybridKeyPair, MlDsa87KeyPair,
};
use rots_crypto_zk::{
    GoldilocksField, XmssKeyPair, XmssSecretState, XMSS_DEFAULT_HEIGHT,
};

use super::cipher::{
    decrypt_secret_key, decrypt_secret_key_v2, encrypt_secret_key_v2, KeystoreMacAad,
};
use super::format::{
    KeystoreData, KEYSTORE_NONCE_SIZE, KEYSTORE_VERSION_CURRENT, KEYSTORE_VERSION_V1,
};
use crate::account::UnlockedWallet;
use crate::error::WalletError;
use crate::kdf::{
    ArgonKdf, DEFAULT_ARGON_M_COST, DEFAULT_ARGON_P_COST, DEFAULT_ARGON_T_COST, KDF_SALT_SIZE,
};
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
            PqcScheme::Xmss => {
                let kp = XmssKeyPair::generate(XMSS_DEFAULT_HEIGHT, rng)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                let raw_state = zeroize::Zeroizing::new(kp.export_secret_state().to_bytes());
                (
                    kp.public_key().to_bytes().to_vec(),
                    raw_state.to_vec(),
                )
            }
        };

        let address = hash512(&pk_bytes);
        Self::seal_keypair(scheme, address, pk_bytes, sk_bytes, password, rng)
    }

    /// Crea o restaura una billetera post-cuántica de forma determinista desde una frase semilla.
    pub fn create_from_mnemonic<R: RngCore + CryptoRng>(
        scheme: PqcScheme,
        mnemonic: &crate::mnemonic::MnemonicPhrase,
        passphrase: &str,
        password: &str,
        rng: &mut R,
    ) -> Result<(Self, UnlockedWallet), WalletError> {
        // AUD5-M06: Derivación endurecida obligatoria con Argon2id (64 MiB, 3 iteraciones)
        let seed = zeroize::Zeroizing::new(mnemonic.to_seed_hardened(passphrase)?);
        let res = match scheme {
            PqcScheme::MlDsa87 => {
                let kp = MlDsa87KeyPair::generate_from_seed(&*seed)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                (kp.public_key().as_bytes().to_vec(), kp.secret_key().as_bytes().to_vec())
            }
            PqcScheme::Falcon1024 => {
                let kp = Falcon1024KeyPair::generate_from_seed(&*seed)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                (kp.public_key().as_bytes().to_vec(), kp.secret_key().as_bytes().to_vec())
            }
            PqcScheme::Hybrid => {
                let kp = HybridKeyPair::generate_from_seed(&*seed)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                let mut sk = Vec::with_capacity(4896 + kp.falcon_keypair().secret_key().as_bytes().len());
                sk.extend_from_slice(kp.mldsa_keypair().secret_key().as_bytes());
                sk.extend_from_slice(kp.falcon_keypair().secret_key().as_bytes());
                (kp.public_key().to_bytes(), sk)
            }
            PqcScheme::Xmss => {
                // C-10: Restaurar XMSS con next_index = 0 puede reutilizar hojas WOTS+ y comprometer la clave.
                // Exigir uso explícito de `restore_xmss_from_mnemonic(..., start_index)`.
                return Err(WalletError::PqcError(
                    "Por seguridad anti-reutilización WOTS+, restaurar una billetera Poseidon2-XMSS desde mnemónico requiere `restore_xmss_from_mnemonic` con `start_index` explícito".into(),
                ));
            }
        };
        drop(seed);
        let (pk_bytes, sk_bytes) = res;
        let address = hash512(&pk_bytes);
        Self::seal_keypair(scheme, address, pk_bytes, sk_bytes, password, rng)
    }

    fn seal_keypair<R: RngCore + CryptoRng>(
        scheme: PqcScheme,
        address: Hash512,
        pk_bytes: Vec<u8>,
        sk_bytes: Vec<u8>,
        password: &str,
        rng: &mut R,
    ) -> Result<(Self, UnlockedWallet), WalletError> {
        let sk_guard = zeroize::Zeroizing::new(sk_bytes);
        let mut salt = [0u8; KDF_SALT_SIZE];
        rng.fill_bytes(&mut salt);

        let mut nonce = [0u8; KEYSTORE_NONCE_SIZE];
        rng.fill_bytes(&mut nonce);

        let argon_m_cost = DEFAULT_ARGON_M_COST;
        let argon_t_cost = DEFAULT_ARGON_T_COST;
        let argon_p_cost = DEFAULT_ARGON_P_COST;

        let (mut cipher_key, mut mac_key) = ArgonKdf::derive_keys_with_params(
            password,
            &salt,
            argon_m_cost,
            argon_t_cost,
            argon_p_cost,
        )?;
        let sk_bytes = sk_guard.to_vec();
        drop(sk_guard);

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let aad = KeystoreMacAad {
            version: KEYSTORE_VERSION_CURRENT,
            scheme,
            created_at,
            argon_m_cost,
            argon_t_cost,
            argon_p_cost,
            salt: &salt,
            nonce: &nonce,
            address: address.as_bytes(),
            public_key: &pk_bytes,
        };

        let (encrypted_sk, auth_tag) =
            encrypt_secret_key_v2(&sk_bytes, &cipher_key, &mac_key, &aad);
        cipher_key.zeroize();
        mac_key.zeroize();

        let data = KeystoreData {
            version: KEYSTORE_VERSION_CURRENT,
            scheme,
            created_at,
            argon_m_cost,
            argon_t_cost,
            argon_p_cost,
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
        let (mut cipher_key, mut mac_key) = ArgonKdf::derive_keys_with_params(
            password,
            &self.data.salt,
            self.data.argon_m_cost,
            self.data.argon_t_cost,
            self.data.argon_p_cost,
        )?;

        let decrypt_res = if self.data.version == KEYSTORE_VERSION_V1 {
            decrypt_secret_key(
                &self.data.encrypted_secret_key,
                &self.data.auth_tag,
                &cipher_key,
                &mac_key,
                &self.data.nonce,
                self.data.scheme,
                &self.data.public_key,
            )
        } else {
            let aad = KeystoreMacAad {
                version: self.data.version,
                scheme: self.data.scheme,
                created_at: self.data.created_at,
                argon_m_cost: self.data.argon_m_cost,
                argon_t_cost: self.data.argon_t_cost,
                argon_p_cost: self.data.argon_p_cost,
                salt: &self.data.salt,
                nonce: &self.data.nonce,
                address: self.data.address.as_bytes(),
                public_key: &self.data.public_key,
            };
            decrypt_secret_key_v2(
                &self.data.encrypted_secret_key,
                &self.data.auth_tag,
                &cipher_key,
                &mac_key,
                &aad,
            )
        };
        cipher_key.zeroize();
        mac_key.zeroize();
        let sk_bytes = decrypt_res?;

        Ok(UnlockedWallet::new(
            self.data.scheme,
            self.data.address,
            self.data.public_key.clone(),
            sk_bytes,
        ))
    }

    /// Re-cifra la clave privada (p. ej. tras reservar un nuevo `next_index` en `Poseidon2-XMSS`)
    /// con un nonce aleatorio fresco y actualiza los campos autenticados del keystore en memoria.
    pub fn update_secret_key<R: RngCore + CryptoRng>(
        &mut self,
        new_sk_bytes: &[u8],
        password: &str,
        rng: &mut R,
    ) -> Result<(), WalletError> {
        let (cipher_key, mac_key) = ArgonKdf::derive_keys_with_params(
            password,
            &self.data.salt,
            self.data.argon_m_cost,
            self.data.argon_t_cost,
            self.data.argon_p_cost,
        )?;
        let cipher_key = zeroize::Zeroizing::new(cipher_key);
        let mac_key = zeroize::Zeroizing::new(mac_key);

        // AUD5-M05: Verificar obligatoriamente que `password` autentica el keystore actual antes de recifrar,
        // impidiendo que una contraseña errónea corrompa silenciosamente el archivo en disco.
        let verify_res = if self.data.version == KEYSTORE_VERSION_V1 {
            decrypt_secret_key(
                &self.data.encrypted_secret_key,
                &self.data.auth_tag,
                &cipher_key,
                &mac_key,
                &self.data.nonce,
                self.data.scheme,
                &self.data.public_key,
            )
        } else {
            let current_aad = KeystoreMacAad {
                version: self.data.version,
                scheme: self.data.scheme,
                created_at: self.data.created_at,
                argon_m_cost: self.data.argon_m_cost,
                argon_t_cost: self.data.argon_t_cost,
                argon_p_cost: self.data.argon_p_cost,
                salt: &self.data.salt,
                nonce: &self.data.nonce,
                address: self.data.address.as_bytes(),
                public_key: &self.data.public_key,
            };
            decrypt_secret_key_v2(
                &self.data.encrypted_secret_key,
                &self.data.auth_tag,
                &cipher_key,
                &mac_key,
                &current_aad,
            )
        };
        let verified_old_sk = zeroize::Zeroizing::new(verify_res?);

        // AUD7-B03: Para keystores Poseidon2-XMSS, exigir preservación de identidad criptográfica
        // (master_seed, pub_seed, height) y monotonicidad estricta de `next_index` (impide rollback de hojas WOTS+).
        if self.data.scheme == PqcScheme::Xmss {
            let old_state = rots_crypto_zk::xmss::XmssSecretState::from_bytes(&verified_old_sk)
                .map_err(|e| WalletError::CorruptedKeystore(format!("Estado XMSS previo inválido: {e}")))?;
            let new_state = rots_crypto_zk::xmss::XmssSecretState::from_bytes(new_sk_bytes)
                .map_err(|e| WalletError::CorruptedKeystore(format!("Nuevo estado XMSS inválido: {e}")))?;
            if new_state.master_seed != old_state.master_seed
                || new_state.pub_seed != old_state.pub_seed
                || new_state.height != old_state.height
            {
                return Err(WalletError::CorruptedKeystore(
                    "Actualización XMSS rechazada: master_seed, pub_seed o height no coinciden con el keystore".into(),
                ));
            }
            if new_state.next_index < old_state.next_index {
                return Err(WalletError::CorruptedKeystore(format!(
                    "Rollback de índice XMSS prohibido: new_next_index={} < old_next_index={}",
                    new_state.next_index, old_state.next_index
                )));
            }
        }

        let mut new_nonce = [0u8; KEYSTORE_NONCE_SIZE];
        rng.fill_bytes(&mut new_nonce);

        let aad = KeystoreMacAad {
            version: KEYSTORE_VERSION_CURRENT,
            scheme: self.data.scheme,
            created_at: self.data.created_at,
            argon_m_cost: self.data.argon_m_cost,
            argon_t_cost: self.data.argon_t_cost,
            argon_p_cost: self.data.argon_p_cost,
            salt: &self.data.salt,
            nonce: &new_nonce,
            address: self.data.address.as_bytes(),
            public_key: &self.data.public_key,
        };

        let (encrypted_sk, auth_tag) =
            encrypt_secret_key_v2(new_sk_bytes, &cipher_key, &mac_key, &aad);

        self.data.version = KEYSTORE_VERSION_CURRENT;
        self.data.nonce = new_nonce;
        self.data.auth_tag = auth_tag;
        self.data.encrypted_secret_key = encrypted_sk;
        Ok(())
    }

    /// Restaura una billetera `Poseidon2-XMSS` desde mnemónico con `start_index` explícito
    /// para impedir reutilización catastrófica de hojas WOTS+ (C-10).
    pub fn restore_xmss_from_mnemonic<R: RngCore + CryptoRng>(
        mnemonic: &crate::mnemonic::MnemonicPhrase,
        passphrase: &str,
        password: &str,
        start_index: u32,
        rng: &mut R,
    ) -> Result<(Self, UnlockedWallet), WalletError> {
        // AUD5-M06: Derivación endurecida obligatoria con Argon2id (64 MiB, 3 iteraciones)
        let seed = zeroize::Zeroizing::new(mnemonic.to_seed_hardened(passphrase)?);
        let m_hash = zeroize::Zeroizing::new(blake3::derive_key("ROTS-XMSS-MASTER-SEED-V1", &*seed));
        let p_hash = zeroize::Zeroizing::new(blake3::derive_key("ROTS-XMSS-PUB-SEED-V1", &*seed));
        drop(seed);
        let mut master_seed = zeroize::Zeroizing::new([0u8; 32]);
        for i in 0..4 {
            let raw = u64::from_le_bytes(m_hash[i * 8..(i + 1) * 8].try_into().unwrap());
            master_seed[i * 8..(i + 1) * 8]
                .copy_from_slice(&GoldilocksField::new(raw).to_le_bytes());
        }
        let mut pub_seed = zeroize::Zeroizing::new([0u8; 16]);
        for i in 0..2 {
            let raw = u64::from_le_bytes(p_hash[i * 8..(i + 1) * 8].try_into().unwrap());
            pub_seed[i * 8..(i + 1) * 8]
                .copy_from_slice(&GoldilocksField::new(raw).to_le_bytes());
        }
        let state = XmssSecretState {
            master_seed: *master_seed,
            pub_seed: *pub_seed,
            height: XMSS_DEFAULT_HEIGHT,
            next_index: start_index,
        };
        let kp = XmssKeyPair::from_secret_state(&state)
            .map_err(|e| WalletError::PqcError(e.to_string()))?;
        let pk_bytes = kp.public_key().to_bytes().to_vec();
        let sk_bytes = kp.export_secret_state().to_bytes().to_vec();
        let address = hash512(&pk_bytes);
        Self::seal_keypair(PqcScheme::Xmss, address, pk_bytes, sk_bytes, password, rng)
    }

    /// Re-cifra la clave privada y persiste atómicamente el keystore en disco (crash-safe, fsync + rename).
    /// M-17: Construye un candidato y solo muta `self` tras confirmar persistencia exitosa en disco.
    pub fn update_secret_key_and_save(
        &mut self,
        path: &std::path::Path,
        new_sk_bytes: &[u8],
        password: &str,
    ) -> Result<(), WalletError> {
        let mut rng = rand_core::OsRng;
        let mut candidate = self.clone();
        candidate.update_secret_key(new_sk_bytes, password, &mut rng)?;
        crate::storage::WalletStore::save(path, &candidate)?;
        *self = candidate;
        Ok(())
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
