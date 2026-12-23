//! Clave pública ML-DSA-87 (NIST FIPS 204 Nivel 5).

use core::fmt;
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Verifier};

use crate::error::PqcError;
use crate::mldsa::signature::MlDsa87Signature;
use crate::traits::PqcPublicKey;

/// Clave pública de 2.592 bytes para verificación de firmas ML-DSA-87.
#[derive(Clone)]
pub struct MlDsa87PublicKey {
    inner: ml_dsa_87::PublicKey,
    bytes: [u8; Self::BYTE_SIZE],
}

impl MlDsa87PublicKey {
    /// Identificador numérico de tipo para ML-DSA-87 (FIPS 204).
    pub const TYPE_TAG: u8 = 1;
    /// Tamaño oficial de la clave pública ML-DSA-87 en bytes.
    pub const BYTE_SIZE: usize = 2592;
    /// Tamaño de la clave pública etiquetada (1 byte de tag + 2.592 bytes).
    pub const TAGGED_BYTE_SIZE: usize = 1 + Self::BYTE_SIZE;

    pub(crate) fn from_inner(inner: ml_dsa_87::PublicKey) -> Self {
        let bytes = inner.clone().into_bytes();
        Self { inner, bytes }
    }

    /// Retorna los bytes de la clave pública precedidos por el tag identificador de esquema (0x01).
    pub fn to_tagged_bytes(&self) -> Vec<u8> {
        let mut tagged = Vec::with_capacity(Self::TAGGED_BYTE_SIZE);
        tagged.push(Self::TYPE_TAG);
        tagged.extend_from_slice(&self.bytes);
        tagged
    }

    /// Construye una clave pública a partir de un arreglo exacto de 2.592 bytes.
    pub fn from_bytes(bytes: [u8; Self::BYTE_SIZE]) -> Result<Self, PqcError> {
        let inner = ml_dsa_87::PublicKey::try_from_bytes(bytes)
            .map_err(|e| PqcError::DeserializationError(e.to_string()))?;
        Ok(Self { inner, bytes })
    }

    /// Intenta construir la clave pública desde un slice de bytes (soporta formato etiquetado o crudo).
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, PqcError> {
        let payload = if slice.len() == Self::TAGGED_BYTE_SIZE && slice[0] == Self::TYPE_TAG {
            &slice[1..]
        } else if slice.len() == Self::BYTE_SIZE {
            slice
        } else {
            return Err(PqcError::InvalidPublicKeyLength {
                expected: Self::BYTE_SIZE,
                found: slice.len(),
            });
        };

        let mut arr = [0u8; Self::BYTE_SIZE];
        arr.copy_from_slice(payload);
        Self::from_bytes(arr)
    }

    /// Retorna los bytes serializados de la clave pública.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; Self::BYTE_SIZE] {
        &self.bytes
    }

    /// Verifica una firma ML-DSA-87 contra un mensaje con el contexto por defecto.
    pub fn verify_signature(&self, message: &[u8], signature: &MlDsa87Signature) -> Result<(), PqcError> {
        self.verify_signature_with_context(message, signature, crate::mldsa::MLDSA_DEFAULT_CONTEXT)
    }

    /// Verifica una firma ML-DSA-87 contra un mensaje con separación de dominio explícita (AUD7-A01 / AUD7-B01).
    pub fn verify_signature_with_context(
        &self,
        message: &[u8],
        signature: &MlDsa87Signature,
        context: &[u8],
    ) -> Result<(), PqcError> {
        let sig_arr: [u8; MlDsa87Signature::BYTE_SIZE] = signature
            .as_bytes()
            .try_into()
            .map_err(|_| PqcError::InvalidSignatureLength {
                expected: MlDsa87Signature::BYTE_SIZE,
                found: signature.as_bytes().len(),
            })?;

        if self.inner.verify(message, &sig_arr, context) {
            Ok(())
        } else {
            Err(PqcError::VerificationFailed)
        }
    }
}

impl PqcPublicKey for MlDsa87PublicKey {
    fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn verify(&self, message: &[u8], signature_bytes: &[u8]) -> Result<(), PqcError> {
        let sig = MlDsa87Signature::try_from_slice(signature_bytes)?;
        self.verify_signature(message, &sig)
    }
}

impl PartialEq for MlDsa87PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for MlDsa87PublicKey {}

impl fmt::Debug for MlDsa87PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsa87PublicKey({} bytes)", Self::BYTE_SIZE)
    }
}
