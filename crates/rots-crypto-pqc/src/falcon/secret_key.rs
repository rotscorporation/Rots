//! Clave privada Falcon-1024 / FN-DSA-1024 (NIST Nivel 5).

use core::fmt;
use falcon::prelude::{DomainSeparation, FnDsaKeyPair};
use zeroize::Zeroize;

use crate::error::PqcError;
use crate::falcon::signature::Falcon1024Signature;
use crate::traits::PqcSecretKey;

/// Clave privada de 2.305 bytes para generación de firmas Falcon-1024.
pub struct Falcon1024SecretKey {
    bytes: zeroize::Zeroizing<Vec<u8>>,
    inner: Option<FnDsaKeyPair>,
}

impl Falcon1024SecretKey {
    /// Tamaño oficial de la clave privada Falcon-1024 en bytes.
    pub const BYTE_SIZE: usize = 2305;

    /// Construye una clave privada desde un vector de bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, PqcError> {
        let bytes = zeroize::Zeroizing::new(bytes);
        if bytes.len() != Self::BYTE_SIZE {
            return Err(PqcError::InvalidSecretKeyLength {
                expected: Self::BYTE_SIZE,
                found: bytes.len(),
            });
        }
        let inner = FnDsaKeyPair::from_private_key(&bytes).map_err(|_| {
            PqcError::DeserializationError(
                "No se pudo inicializar la estructura FnDsaKeyPair desde la clave privada".into(),
            )
        })?;
        Ok(Self {
            bytes,
            inner: Some(inner),
        })
    }

    /// Intenta construir la clave privada desde un slice de bytes.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, PqcError> {
        Self::from_bytes(slice.to_vec())
    }

    /// Retorna los bytes serializados de la clave privada.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Firma un mensaje arbitrario utilizando el par interno precalculado con el contexto por defecto.
    pub fn sign_message(&self, message: &[u8]) -> Result<Falcon1024Signature, PqcError> {
        self.sign_message_with_context(message, super::FALCON_DEFAULT_CONTEXT)
    }

    /// Firma un mensaje arbitrario utilizando una etiqueta de contexto explícita (max 255 bytes).
    pub fn sign_message_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Falcon1024Signature, PqcError> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| PqcError::SigningError("Clave privada Falcon-1024 ya fue zeroizada".into()))?;
        let sig = inner
            .sign(message, &DomainSeparation::Context(context))
            .map_err(|_| PqcError::SigningError("Fallo en el algoritmo de firma Falcon".into()))?;

        Falcon1024Signature::from_bytes(sig.to_bytes().to_vec())
    }
}

impl PqcSecretKey for Falcon1024SecretKey {
    fn as_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Borrowed(&self.bytes)
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PqcError> {
        let sig = self.sign_message(message)?;
        Ok(sig.as_bytes().to_vec())
    }
}

impl Clone for Falcon1024SecretKey {
    fn clone(&self) -> Self {
        let inner = self
            .inner
            .as_ref()
            .and_then(|_| FnDsaKeyPair::from_private_key(&self.bytes).ok());
        Self {
            bytes: self.bytes.clone(),
            inner,
        }
    }
}

impl zeroize::Zeroize for Falcon1024SecretKey {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
        self.inner = None;
    }
}

impl Drop for Falcon1024SecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for Falcon1024SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Falcon1024SecretKey([PROTECTED])")
    }
}
