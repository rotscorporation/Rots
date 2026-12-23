//! Clave privada dual híbrida (ML-DSA-87 + Falcon-1024).

use std::borrow::Cow;
use zeroize::{Zeroize, Zeroizing};

use crate::error::PqcError;
use crate::falcon::Falcon1024SecretKey;
use crate::mldsa::MlDsa87SecretKey;
use crate::traits::PqcSecretKey;

/// Clave privada dual híbrida que combina ML-DSA-87 y Falcon-1024.
///
/// No duplica ni almacena en caché copias redundantes de los bytes secretos en memoria;
/// el material sensible reside exclusivamente en `mldsa_sk` y `falcon_sk`, cada uno con
/// su propio mecanismo de limpieza segura `Drop + Zeroize`.
#[derive(Clone)]
pub struct HybridSecretKey {
    pub mldsa_sk: MlDsa87SecretKey,
    pub falcon_sk: Falcon1024SecretKey,
}

impl HybridSecretKey {
    /// Construye una nueva clave privada híbrida a partir de sus componentes.
    pub fn new(mldsa_sk: MlDsa87SecretKey, falcon_sk: Falcon1024SecretKey) -> Self {
        Self {
            mldsa_sk,
            falcon_sk,
        }
    }

    /// Deserializa la clave privada híbrida a partir de una secuencia de bytes
    /// envolviendo las claves intermedias en `Zeroizing` para evitar que queden claves
    /// privadas militares en memoria no inicializada.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let expected_len = MlDsa87SecretKey::BYTE_SIZE + Falcon1024SecretKey::BYTE_SIZE;
        if bytes.len() != expected_len {
            return Err(PqcError::InvalidSecretKeyLength {
                expected: expected_len,
                found: bytes.len(),
            });
        }

        let mldsa_intermediate = Zeroizing::new(bytes[..MlDsa87SecretKey::BYTE_SIZE].to_vec());
        let mldsa_sk = MlDsa87SecretKey::try_from_slice(&mldsa_intermediate)?;

        let falcon_intermediate = Zeroizing::new(bytes[MlDsa87SecretKey::BYTE_SIZE..].to_vec());
        let falcon_sk = Falcon1024SecretKey::try_from_slice(&falcon_intermediate)?;

        Ok(Self::new(mldsa_sk, falcon_sk))
    }

    /// Retorna los bytes serializados de la clave privada híbrida envueltos en `Zeroizing`
    /// para asegurar la limpieza automática de la memoria cuando se descarte.
    pub fn to_zeroizing_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(
            Vec::with_capacity(self.mldsa_sk.as_bytes().len() + self.falcon_sk.as_bytes().len()),
        );
        out.extend_from_slice(self.mldsa_sk.as_bytes().as_ref());
        out.extend_from_slice(self.falcon_sk.as_bytes().as_ref());
        out
    }

    /// Retorna los bytes serializados de la clave privada híbrida generados bajo demanda.
    #[deprecated(note = "Usar `to_zeroizing_bytes()` para garantizar borrado RAII en RAM (AUD5-B02)")]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_zeroizing_bytes().to_vec()
    }
}

impl PqcSecretKey for HybridSecretKey {
    #[inline]
    fn as_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.to_zeroizing_bytes().to_vec())
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PqcError> {
        let mldsa_sig = self
            .mldsa_sk
            .sign_message_with_context(message, crate::mldsa::MLDSA_DOMAIN_HYBRID)?;
        let falcon_sig = self
            .falcon_sk
            .sign_message_with_context(message, crate::falcon::FALCON_DOMAIN_HYBRID)?;
        let hybrid_sig = crate::hybrid::HybridPqcSignature::new(mldsa_sig, falcon_sig);
        Ok(hybrid_sig.to_bytes())
    }
}

impl Zeroize for HybridSecretKey {
    fn zeroize(&mut self) {
        self.mldsa_sk.zeroize();
        self.falcon_sk.zeroize();
    }
}

impl Drop for HybridSecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}
