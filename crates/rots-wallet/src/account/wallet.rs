//! Estructura de billetera desbloqueada en memoria con borrado seguro (Zeroize).

use rots_crypto_hash::Hash512;
use rots_crypto_pqc::{
    Falcon1024PublicKey, Falcon1024SecretKey, Falcon1024Signature, HybridPqcSignature,
    HybridPublicKey, MlDsa87PublicKey, MlDsa87SecretKey, MlDsa87Signature,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::WalletError;
use crate::scheme::PqcScheme;

/// Billetera desbloqueada que contiene las claves privadas en memoria RAM.
///
/// La clave privada implementa `Drop` con `Zeroize`, lo que garantiza que los bytes
/// secretos sean sobreescritos con ceros tan pronto como la billetera salga de ámbito.
#[derive(Clone)]
pub struct UnlockedWallet {
    scheme: PqcScheme,
    address: Hash512,
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
}

impl PartialEq for UnlockedWallet {
    fn eq(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.address == other.address
            && self.public_key == other.public_key
            && self.secret_key.as_slice().ct_eq(other.secret_key.as_slice()).unwrap_u8() == 1
    }
}

impl Eq for UnlockedWallet {}

impl core::fmt::Debug for UnlockedWallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnlockedWallet")
            .field("scheme", &self.scheme)
            .field("address", &self.address)
            .field("public_key_len", &self.public_key.len())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

impl UnlockedWallet {
    /// Inicializa una billetera desbloqueada.
    pub fn new(
        scheme: PqcScheme,
        address: Hash512,
        public_key: Vec<u8>,
        secret_key: Vec<u8>,
    ) -> Self {
        Self {
            scheme,
            address,
            public_key,
            secret_key,
        }
    }

    /// Retorna la dirección pública ROTS.
    #[inline]
    pub fn address(&self) -> Hash512 {
        self.address
    }

    /// Retorna el esquema post-cuántico.
    #[inline]
    pub fn scheme(&self) -> PqcScheme {
        self.scheme
    }

    /// Retorna los bytes de la clave pública.
    #[inline]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Retorna una referencia a los bytes secretos (para operaciones de firma o exportación autorizada).
    #[inline]
    pub fn secret_key_bytes(&self) -> &[u8] {
        &self.secret_key
    }

    /// Firma un mensaje arbitrario (o hash de transacción sighash) utilizando la clave post-cuántica.
    pub fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, WalletError> {
        match self.scheme {
            PqcScheme::MlDsa87 => {
                let sk = MlDsa87SecretKey::try_from_slice(&self.secret_key)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                let sig = sk
                    .sign_message(message)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                Ok(sig.as_bytes().to_vec())
            }
            PqcScheme::Falcon1024 => {
                let sk = Falcon1024SecretKey::try_from_slice(&self.secret_key)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                let sig = sk
                    .sign_message(message)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                Ok(sig.as_bytes().to_vec())
            }
            PqcScheme::Hybrid => {
                if self.secret_key.len() < MlDsa87SecretKey::BYTE_SIZE {
                    return Err(WalletError::CorruptedKeystore(
                        "Clave privada híbrida truncada".into(),
                    ));
                }
                let mldsa_slice = &self.secret_key[..MlDsa87SecretKey::BYTE_SIZE];
                let falcon_slice = &self.secret_key[MlDsa87SecretKey::BYTE_SIZE..];

                let mldsa_sk = MlDsa87SecretKey::try_from_slice(mldsa_slice)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                let falcon_sk = Falcon1024SecretKey::try_from_slice(falcon_slice)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;

                let mldsa_sig = mldsa_sk
                    .sign_message(message)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                let falcon_sig = falcon_sk
                    .sign_message(message)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;

                let hybrid_sig = HybridPqcSignature::new(mldsa_sig, falcon_sig);
                Ok(hybrid_sig.to_bytes())
            }
        }
    }

    /// Verifica que una firma sea válida contra la clave pública de esta cuenta.
    pub fn verify_signature(&self, message: &[u8], signature: &[u8]) -> bool {
        match self.scheme {
            PqcScheme::MlDsa87 => {
                if let Ok(pk) = MlDsa87PublicKey::try_from_slice(&self.public_key) {
                    if let Ok(sig) = MlDsa87Signature::try_from_slice(signature) {
                        pk.verify_signature(message, &sig).is_ok()
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            PqcScheme::Falcon1024 => {
                if let Ok(pk) = Falcon1024PublicKey::try_from_slice(&self.public_key) {
                    if let Ok(sig) = Falcon1024Signature::try_from_slice(signature) {
                        pk.verify_signature(message, &sig).is_ok()
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            PqcScheme::Hybrid => {
                if let Ok(pk) = HybridPublicKey::from_bytes(&self.public_key) {
                    if let Ok(sig) = HybridPqcSignature::from_bytes(signature) {
                        pk.verify_signature(message, &sig).is_ok()
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
        }
    }
}

impl Drop for UnlockedWallet {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}
