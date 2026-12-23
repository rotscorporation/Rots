//! Firma dual post-cuántica híbrida (ML-DSA-87 + Falcon-1024).

use std::borrow::Cow;
use crate::error::PqcError;
use crate::falcon::Falcon1024Signature;
use crate::mldsa::MlDsa87Signature;

/// Firma compuesta que combina dos algoritmos post-cuánticos sobre retículos matemáticos distintos.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPqcSignature {
    mldsa_signature: MlDsa87Signature,
    falcon_signature: Falcon1024Signature,
    cached_bytes: Vec<u8>,
}

impl HybridPqcSignature {
    /// Construye una nueva firma híbrida precalculando y cacheando su serialización canónica.
    pub fn new(mldsa_signature: MlDsa87Signature, falcon_signature: Falcon1024Signature) -> Self {
        let mldsa_bytes = mldsa_signature.as_bytes();
        let falcon_bytes = falcon_signature.as_bytes();

        let mut cached_bytes = Vec::with_capacity(8 + mldsa_bytes.len() + falcon_bytes.len());
        cached_bytes.extend_from_slice(&(mldsa_bytes.len() as u32).to_le_bytes());
        cached_bytes.extend_from_slice(mldsa_bytes);
        cached_bytes.extend_from_slice(&(falcon_bytes.len() as u32).to_le_bytes());
        cached_bytes.extend_from_slice(falcon_bytes);

        Self {
            mldsa_signature,
            falcon_signature,
            cached_bytes,
        }
    }

    /// Acceso inmutable al componente de firma ML-DSA-87 preservando `cached_bytes` (AUD9-B02).
    #[inline]
    pub fn mldsa_signature(&self) -> &MlDsa87Signature {
        &self.mldsa_signature
    }

    /// Acceso inmutable al componente de firma Falcon-1024 preservando `cached_bytes` (AUD9-B02).
    #[inline]
    pub fn falcon_signature(&self) -> &Falcon1024Signature {
        &self.falcon_signature
    }

    /// Serializa la firma compuesta a formato canónico con prefijos de longitud de 4 bytes en little-endian.
    #[inline]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.cached_bytes.clone()
    }

    /// Retorna una referencia prestada a los bytes serializados en caché.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.cached_bytes
    }

    /// Deserializa la firma compuesta desde bytes con validaciones descriptivas de límites.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() < 8 {
            return Err(PqcError::DeserializationError(format!(
                "Longitud insuficiente para firma híbrida (mínimo 8 bytes de cabecera, encontrados {})",
                bytes.len()
            )));
        }

        let mldsa_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        if mldsa_len != MlDsa87Signature::BYTE_SIZE {
            return Err(PqcError::DeserializationError(format!(
                "Longitud de firma ML-DSA inválida: se esperaban {} bytes, se encontraron {}",
                MlDsa87Signature::BYTE_SIZE,
                mldsa_len
            )));
        }
        let mldsa_start = 4;
        let mldsa_end = mldsa_start + mldsa_len;

        if bytes.len() < mldsa_end + 4 {
            return Err(PqcError::DeserializationError(format!(
                "Firma híbrida truncada en segmento ML-DSA (longitud declarada: {}, bytes disponibles: {})",
                mldsa_len,
                bytes.len().saturating_sub(mldsa_start)
            )));
        }

        let mldsa_sig = MlDsa87Signature::try_from_slice(&bytes[mldsa_start..mldsa_end])
            .map_err(|e| PqcError::DeserializationError(format!("Componente ML-DSA inválido en firma híbrida: {e}")))?;

        let falcon_len = u32::from_le_bytes(bytes[mldsa_end..mldsa_end + 4].try_into().unwrap()) as usize;
        let falcon_start = mldsa_end + 4;
        let falcon_end = falcon_start.checked_add(falcon_len).ok_or_else(|| {
            PqcError::DeserializationError("Desbordamiento de longitud en segmento Falcon de firma híbrida".into())
        })?;

        if bytes.len() < falcon_end {
            return Err(PqcError::DeserializationError(format!(
                "Firma híbrida truncada en segmento Falcon (longitud declarada: {}, bytes disponibles: {})",
                falcon_len,
                bytes.len().saturating_sub(falcon_start)
            )));
        }

        if bytes.len() != falcon_end {
            return Err(PqcError::DeserializationError("Bytes residuales espurios".into()));
        }

        let falcon_sig = Falcon1024Signature::try_from_slice(&bytes[falcon_start..falcon_end])
            .map_err(|e| PqcError::DeserializationError(format!("Componente Falcon inválido en firma híbrida: {e}")))?;

        Ok(Self {
            mldsa_signature: mldsa_sig,
            falcon_signature: falcon_sig,
            cached_bytes: bytes.to_vec(),
        })
    }
}

impl crate::traits::PqcSignature for HybridPqcSignature {
    #[inline]
    fn to_bytes(&self) -> Vec<u8> {
        self.cached_bytes.clone()
    }

    #[inline]
    fn as_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(&self.cached_bytes)
    }
}
