//! Clave pública Falcon-1024 / FN-DSA-1024 (NIST Nivel 5).

use core::fmt;
use falcon::prelude::{DomainSeparation, FnDsaSignature};

use crate::error::PqcError;
use crate::falcon::signature::Falcon1024Signature;
use crate::traits::PqcPublicKey;

/// Clave pública de 1.793 bytes para verificación de firmas Falcon-1024.
#[derive(Clone, PartialEq, Eq)]
pub struct Falcon1024PublicKey {
    bytes: Vec<u8>,
}

impl Falcon1024PublicKey {
    /// Identificador numérico de tipo para Falcon-1024 (FIPS 206).
    pub const TYPE_TAG: u8 = 2;
    /// Tamaño oficial de la clave pública Falcon-1024 en bytes.
    pub const BYTE_SIZE: usize = 1793;
    /// Tamaño de la clave pública etiquetada (1 byte de tag + 1.793 bytes).
    pub const TAGGED_BYTE_SIZE: usize = 1 + Self::BYTE_SIZE;

    /// Retorna los bytes de la clave pública precedidos por el tag identificador de esquema (0x02).
    pub fn to_tagged_bytes(&self) -> Vec<u8> {
        let mut tagged = Vec::with_capacity(Self::TAGGED_BYTE_SIZE);
        tagged.push(Self::TYPE_TAG);
        tagged.extend_from_slice(&self.bytes);
        tagged
    }

    /// Construye una clave pública desde un vector de bytes (soporta formato etiquetado o crudo).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, PqcError> {
        if bytes.len() == Self::TAGGED_BYTE_SIZE && bytes[0] == Self::TYPE_TAG {
            Ok(Self {
                bytes: bytes[1..].to_vec(),
            })
        } else if bytes.len() == Self::BYTE_SIZE {
            Ok(Self { bytes })
        } else {
            Err(PqcError::InvalidPublicKeyLength {
                expected: Self::BYTE_SIZE,
                found: bytes.len(),
            })
        }
    }

    /// Intenta construir la clave pública desde un slice de bytes.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, PqcError> {
        Self::from_bytes(slice.to_vec())
    }

    /// Retorna los bytes serializados de la clave pública.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Verifica una firma Falcon-1024 contra un mensaje usando separación de dominio por defecto.
    pub fn verify_signature(&self, message: &[u8], signature: &Falcon1024Signature) -> Result<(), PqcError> {
        self.verify_signature_with_context(message, signature, super::FALCON_DEFAULT_CONTEXT)
    }

    /// Verifica una firma Falcon-1024 contra un mensaje usando una etiqueta de contexto explícita.
    pub fn verify_signature_with_context(
        &self,
        message: &[u8],
        signature: &Falcon1024Signature,
        context: &[u8],
    ) -> Result<(), PqcError> {
        FnDsaSignature::verify(
            signature.as_bytes(),
            &self.bytes,
            message,
            &DomainSeparation::Context(context),
        )
        .map_err(|_| PqcError::VerificationFailed)
    }
}

impl PqcPublicKey for Falcon1024PublicKey {
    fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn verify(&self, message: &[u8], signature_bytes: &[u8]) -> Result<(), PqcError> {
        let sig = Falcon1024Signature::try_from_slice(signature_bytes)?;
        self.verify_signature(message, &sig)
    }
}

impl fmt::Debug for Falcon1024PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Falcon1024PublicKey({} bytes)", self.bytes.len())
    }
}
