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
    inner: Option<ml_dsa_87::PrivateKey>,
    bytes: zeroize::Zeroizing<[u8; Self::BYTE_SIZE]>,
}

impl MlDsa87SecretKey {
    /// Tamaño oficial de la clave privada ML-DSA-87 en bytes.
    pub const BYTE_SIZE: usize = 4896;

    pub(crate) fn from_inner(inner: ml_dsa_87::PrivateKey) -> Self {
        let bytes = zeroize::Zeroizing::new(inner.clone().into_bytes());
        Self {
            inner: Some(inner),
            bytes,
        }
    }

    /// Construye una clave privada desde un arreglo de 4.896 bytes.
    pub fn from_bytes(bytes: [u8; Self::BYTE_SIZE]) -> Result<Self, PqcError> {
        let bytes = zeroize::Zeroizing::new(bytes);
        let inner = ml_dsa_87::PrivateKey::try_from_bytes(*bytes)
            .map_err(|e| PqcError::DeserializationError(e.to_string()))?;
        Ok(Self {
            inner: Some(inner),
            bytes,
        })
    }

    /// Intenta construir la clave privada desde un slice de bytes.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, PqcError> {
        if slice.len() != Self::BYTE_SIZE {
            return Err(PqcError::InvalidSecretKeyLength {
                expected: Self::BYTE_SIZE,
                found: slice.len(),
            });
        }
        let mut arr = zeroize::Zeroizing::new([0u8; Self::BYTE_SIZE]);
        arr.copy_from_slice(slice);
        let inner = ml_dsa_87::PrivateKey::try_from_bytes(*arr)
            .map_err(|e| PqcError::DeserializationError(e.to_string()))?;
        Ok(Self {
            inner: Some(inner),
            bytes: arr,
        })
    }

    /// Retorna los bytes serializados de la clave privada.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; Self::BYTE_SIZE] {
        &self.bytes
    }

    /// Firma un mensaje utilizando el generador determinista FIPS 204 con el contexto por defecto.
    pub fn sign_message(&self, message: &[u8]) -> Result<MlDsa87Signature, PqcError> {
        self.sign_message_with_context(message, crate::mldsa::MLDSA_DEFAULT_CONTEXT)
    }

    /// Firma un mensaje utilizando el generador determinista FIPS 204 con separación de dominio explícita (AUD7-A01).
    pub fn sign_message_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<MlDsa87Signature, PqcError> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| PqcError::SigningError("Clave privada ML-DSA-87 ya fue zeroizada".into()))?;
        let sig = inner
            .try_sign(message, context)
            .map_err(|e| PqcError::SigningError(e.to_string()))?;

        MlDsa87Signature::from_bytes(sig.to_vec())
    }
}

impl PqcSecretKey for MlDsa87SecretKey {
    fn as_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Borrowed(&*self.bytes)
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
            bytes: self.bytes.clone(),
        }
    }
}

impl Zeroize for MlDsa87SecretKey {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
        self.inner = None;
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
