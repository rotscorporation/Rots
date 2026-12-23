//! Clave pública dual híbrida (ML-DSA-87 + Falcon-1024).

use crate::error::PqcError;
use crate::falcon::Falcon1024PublicKey;
use crate::hybrid::signature::HybridPqcSignature;
use crate::mldsa::MlDsa87PublicKey;
use crate::traits::PqcPublicKey;

/// Clave pública híbrida que exige la verificación simultánea de ambos esquemas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPublicKey {
    mldsa_pk: MlDsa87PublicKey,
    falcon_pk: Falcon1024PublicKey,
    cached_bytes: Vec<u8>,
}

impl HybridPublicKey {
    /// Identificador numérico de tipo para el esquema Híbrido dual.
    pub const TYPE_TAG: u8 = 3;
    pub const BYTE_SIZE: usize = MlDsa87PublicKey::BYTE_SIZE + Falcon1024PublicKey::BYTE_SIZE;
    pub const TAGGED_BYTE_SIZE: usize = 1 + Self::BYTE_SIZE;

    /// Construye una clave pública híbrida a partir de sus componentes ML-DSA-87 y Falcon-1024.
    pub fn new(mldsa_pk: MlDsa87PublicKey, falcon_pk: Falcon1024PublicKey) -> Self {
        let mut cached_bytes = Vec::with_capacity(Self::BYTE_SIZE);
        cached_bytes.extend_from_slice(mldsa_pk.as_bytes());
        cached_bytes.extend_from_slice(falcon_pk.as_bytes());
        Self {
            mldsa_pk,
            falcon_pk,
            cached_bytes,
        }
    }

    /// Acceso inmutable al componente ML-DSA-87 preservando la invariante de `cached_bytes` (AUD9-B02).
    #[inline]
    pub fn mldsa_pk(&self) -> &MlDsa87PublicKey {
        &self.mldsa_pk
    }

    /// Acceso inmutable al componente Falcon-1024 preservando la invariante de `cached_bytes` (AUD9-B02).
    #[inline]
    pub fn falcon_pk(&self) -> &Falcon1024PublicKey {
        &self.falcon_pk
    }

    /// Retorna los bytes de la clave pública híbrida precedidos por el tag identificador de esquema (0x03).
    pub fn to_tagged_bytes(&self) -> Vec<u8> {
        let mut tagged = Vec::with_capacity(Self::TAGGED_BYTE_SIZE);
        tagged.push(Self::TYPE_TAG);
        tagged.extend_from_slice(&self.cached_bytes);
        tagged
    }

    /// Serializa ambas claves públicas de forma canónica (4.385 bytes sin tag).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.cached_bytes.clone()
    }

    /// Deserializa la clave pública híbrida desde bytes (soporta formato etiquetado o crudo).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let raw = if bytes.len() == Self::TAGGED_BYTE_SIZE && bytes[0] == Self::TYPE_TAG {
            &bytes[1..]
        } else if bytes.len() == Self::BYTE_SIZE {
            bytes
        } else {
            return Err(PqcError::InvalidPublicKeyLength {
                expected: Self::BYTE_SIZE,
                found: bytes.len(),
            });
        };

        let mldsa_slice = &raw[..MlDsa87PublicKey::BYTE_SIZE];
        let falcon_slice = &raw[MlDsa87PublicKey::BYTE_SIZE..];

        let mldsa_pk = MlDsa87PublicKey::try_from_slice(mldsa_slice)?;
        let falcon_pk = Falcon1024PublicKey::try_from_slice(falcon_slice)?;

        Ok(Self::new(mldsa_pk, falcon_pk))
    }

    /// Verifica que la firma híbrida sea válida en ambos esquemas con separación de dominio híbrida (AUD7-A01).
    pub fn verify_signature(&self, message: &[u8], signature: &HybridPqcSignature) -> Result<(), PqcError> {
        self.mldsa_pk.verify_signature_with_context(
            message,
            signature.mldsa_signature(),
            crate::mldsa::MLDSA_DOMAIN_HYBRID,
        )?;
        self.falcon_pk.verify_signature_with_context(
            message,
            signature.falcon_signature(),
            crate::falcon::FALCON_DOMAIN_HYBRID,
        )?;
        Ok(())
    }
}

impl PqcPublicKey for HybridPublicKey {
    fn as_bytes(&self) -> &[u8] {
        &self.cached_bytes
    }

    fn verify(&self, message: &[u8], signature_bytes: &[u8]) -> Result<(), PqcError> {
        let sig = HybridPqcSignature::from_bytes(signature_bytes)?;
        self.verify_signature(message, &sig)
    }
}
