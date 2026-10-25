//! Traits unificados para esquemas de firma digital post-cuántica.

use std::borrow::Cow;
use crate::error::PqcError;

/// Comportamiento exigido para cualquier firma digital post-cuántica fuertemente tipada.
pub trait PqcSignature: Clone + Send + Sync {
    /// Devuelve los bytes serializados de la firma digital en un vector.
    fn to_bytes(&self) -> Vec<u8>;

    /// Devuelve los bytes de la firma digital como un slice (prestado o propio).
    fn as_bytes(&self) -> Cow<'_, [u8]>;
}

/// Comportamiento exigido para cualquier clave pública post-cuántica.
pub trait PqcPublicKey: Send + Sync {
    /// Devuelve la representación canónica en bytes de la clave pública.
    fn as_bytes(&self) -> &[u8];

    /// Verifica una firma digital contra un mensaje.
    fn verify(&self, message: &[u8], signature_bytes: &[u8]) -> Result<(), PqcError>;
}

/// Comportamiento exigido para cualquier clave privada post-cuántica.
pub trait PqcSecretKey: Send + Sync {
    /// Devuelve los bytes serializados de la clave privada (prestados o propios).
    fn as_bytes(&self) -> Cow<'_, [u8]>;

    /// Firma un mensaje arbitrario devolviendo los bytes de la firma.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PqcError>;
}

/// Comportamiento para un par de claves post-cuánticas con tipos fuertemente asociados.
pub trait PqcKeyPair: Sized + Send + Sync {
    type PublicKey: PqcPublicKey;
    type SecretKey: PqcSecretKey;
    type Signature: PqcSignature;

    /// Genera un nuevo par de claves utilizando entropía del sistema.
    fn generate() -> Result<Self, PqcError>;

    /// Retorna una referencia a la clave pública.
    fn public_key(&self) -> &Self::PublicKey;

    /// Retorna una referencia a la clave privada.
    fn secret_key(&self) -> &Self::SecretKey;

    /// Firma un mensaje produciendo una firma fuertemente tipada.
    fn sign(&self, message: &[u8]) -> Result<Self::Signature, PqcError>;
}
