//! Clave privada ML-DSA-87 (NIST FIPS 204 Nivel 5).

use core::fmt;
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Signer};
use zeroize::Zeroize;

use crate::error::PqcError;
use crate::mldsa::signature::MlDsa87Signature;
use crate::traits::PqcSecretKey;

/// Clave privada de 4.896 bytes para generación de firmas ML-DSA-87.
pub struct MlDsa87SecretKey {
    inner: ml_dsa_87::PrivateKey,
    bytes: [u8; Self::BYTE_SIZE],
}

impl MlDsa87SecretKey {
    /// Tamaño oficial de la clave privada ML-DSA-87 en bytes.
    pub const BYTE_SIZE: usize = 4896;

    pub(crate) fn from_inner(inner: ml_dsa_87::PrivateKey) -> Self {
        let bytes = inner.clone().into_bytes();
        Self { inner, bytes }
    }

    /// Construye una clave privada desde un arreglo de 4.896 bytes.
    pub fn from_bytes(bytes: [u8; Self::BYTE_SIZE]) -> Result<Self, PqcError> {
        let inner = ml_dsa_87::PrivateKey::try_from_bytes(bytes)
            .map_err(|e| PqcError::DeserializationError(e.to_string()))?;
        Ok(Self { inner, bytes })
    }

    /// Intenta construir la clave privada desde un slice de bytes.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, PqcError> {
        if slice.len() != Self::BYTE_SIZE {
            return Err(PqcError::InvalidSecretKeyLength {
                expected: Self::BYTE_SIZE,
                found: slice.len(),
            });
        }
        let mut arr = [0u8; Self::BYTE_SIZE];
        arr.copy_from_slice(slice);
        Self::from_bytes(arr)
    }

    /// Retorna los bytes serializados de la clave privada.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; Self::BYTE_SIZE] {
        &self.bytes
    }

    /// Firma un mensaje utilizando el generador determinista FIPS 204.
    pub fn sign_message(&self, message: &[u8]) -> Result<MlDsa87Signature, PqcError> {
        let sig = self
            .inner
            .try_sign(message, b"")
            .map_err(|e| PqcError::SigningError(e.to_string()))?;

        MlDsa87Signature::from_bytes(sig.to_vec())
    }
}

impl PqcSecretKey for MlDsa87SecretKey {
    fn as_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Borrowed(&self.bytes)
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PqcError> {
        let sig = self.sign_message(message)?;
        Ok(sig.as_bytes().to_vec())
    }
}

impl Clone for MlDsa87SecretKey {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            bytes: self.bytes,
        }
    }
}

impl Zeroize for MlDsa87SecretKey {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl Drop for MlDsa87SecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for MlDsa87SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsa87SecretKey([PROTECTED])")
    }
}
