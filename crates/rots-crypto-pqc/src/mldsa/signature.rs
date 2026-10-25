//! Firma digital ML-DSA-87 (NIST FIPS 204 Nivel 5).

use core::fmt;
use crate::error::PqcError;

/// Firma digital generada por ML-DSA-87.
/// Tamaño estándar NIST FIPS 204: 4.627 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa87Signature(pub Vec<u8>);

impl MlDsa87Signature {
    /// Tamaño exacto en bytes de una firma ML-DSA-87 según FIPS 204.
    pub const BYTE_SIZE: usize = 4627;

    /// Construye la firma a partir de un vector de bytes validando su tamaño exacto.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, PqcError> {
        if bytes.len() != Self::BYTE_SIZE {
            return Err(PqcError::InvalidSignatureLength {
                expected: Self::BYTE_SIZE,
                found: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    /// Intenta construir la firma a partir de un slice de bytes.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, PqcError> {
        if slice.len() != Self::BYTE_SIZE {
            return Err(PqcError::InvalidSignatureLength {
                expected: Self::BYTE_SIZE,
                found: slice.len(),
            });
        }
        Ok(Self(slice.to_vec()))
    }

    /// Devuelve los bytes de la firma.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for MlDsa87Signature {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl crate::traits::PqcSignature for MlDsa87Signature {
    #[inline]
    fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }

    #[inline]
    fn as_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Borrowed(&self.0)
    }
}

impl fmt::Debug for MlDsa87Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsa87Signature({} bytes)", self.0.len())
    }
}
