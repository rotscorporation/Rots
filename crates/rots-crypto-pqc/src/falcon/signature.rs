//! Firma digital Falcon-1024 / FN-DSA-1024 (NIST Nivel 5).

use core::fmt;
use crate::error::PqcError;

/// Firma digital generada por Falcon-1024 (FN-DSA).
/// Tamaño dinámico de firma compacta: aproximadamente 1.280 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Falcon1024Signature(pub Vec<u8>);

impl Falcon1024Signature {
    /// Longitud máxima admisible en bytes para una firma Falcon-1024 (el tamaño típico oscila entre 1.280 y 1.700 bytes).
    pub const MAX_BYTE_SIZE: usize = 2048;

    /// Construye la firma a partir de un vector de bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, PqcError> {
        if bytes.is_empty() || bytes.len() > Self::MAX_BYTE_SIZE {
            return Err(PqcError::InvalidSignatureLength {
                expected: Self::MAX_BYTE_SIZE,
                found: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    /// Intenta construir la firma a partir de un slice de bytes.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, PqcError> {
        Self::from_bytes(slice.to_vec())
    }

    /// Retorna una referencia a los bytes de la firma.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Falcon1024Signature {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl crate::traits::PqcSignature for Falcon1024Signature {
    #[inline]
    fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }

    #[inline]
    fn as_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Borrowed(&self.0)
    }
}

impl fmt::Debug for Falcon1024Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Falcon1024Signature({} bytes)", self.0.len())
    }
}
