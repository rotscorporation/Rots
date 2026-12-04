//! Par de claves Falcon-1024 / FN-DSA-1024 (NIST Nivel 5).

use falcon::prelude::{DomainSeparation, FnDsaKeyPair};

use crate::error::PqcError;
use crate::falcon::public_key::Falcon1024PublicKey;
use crate::falcon::secret_key::Falcon1024SecretKey;
use crate::falcon::signature::Falcon1024Signature;
use crate::traits::PqcKeyPair;

/// Par de claves post-cuánticas Falcon-1024.
pub struct Falcon1024KeyPair {
    inner: FnDsaKeyPair,
    public_key: Falcon1024PublicKey,
    secret_key: Falcon1024SecretKey,
}

impl Falcon1024KeyPair {
    /// Genera un nuevo par de claves Falcon-1024 (logn = 10, NIST Nivel V).
    pub fn generate() -> Result<Self, PqcError> {
        let inner = FnDsaKeyPair::generate(10)
            .map_err(|_| PqcError::KeyGenerationError("Fallo al generar par Falcon-1024".into()))?;

        let public_key = Falcon1024PublicKey::from_bytes(inner.public_key().to_vec())?;
        let secret_key = Falcon1024SecretKey::from_bytes(inner.private_key().to_vec())?;

        Ok(Self {
            inner,
            public_key,
            secret_key,
        })
    }

    /// Genera un par de claves Falcon-1024 de forma determinista a partir de una semilla maestra.
    pub fn generate_from_seed(seed: &[u8]) -> Result<Self, PqcError> {
        use zeroize::Zeroize;
        let mut derived = crate::seed::derive_subseed("ROTS-FALCON1024-KEYGEN-V1", seed);
        let res = FnDsaKeyPair::generate_deterministic(&derived, 10);
        derived.zeroize();
        let inner = res
            .map_err(|_| PqcError::KeyGenerationError("Fallo al generar par Falcon-1024 determinista".into()))?;

        let public_key = Falcon1024PublicKey::from_bytes(inner.public_key().to_vec())?;
        let secret_key = Falcon1024SecretKey::from_bytes(inner.private_key().to_vec())?;

        Ok(Self {
            inner,
            public_key,
            secret_key,
        })
    }

    /// Retorna una referencia a la clave pública.
    #[inline]
    pub fn public_key(&self) -> &Falcon1024PublicKey {
        &self.public_key
    }

    /// Retorna una referencia a la clave privada.
    #[inline]
    pub fn secret_key(&self) -> &Falcon1024SecretKey {
        &self.secret_key
    }

    /// Firma un mensaje produciendo una firma fuertemente tipada con separación de dominio por defecto (`rots-bft-vote`).
    pub fn sign(&self, message: &[u8]) -> Result<Falcon1024Signature, PqcError> {
        self.sign_with_context(message, super::FALCON_DEFAULT_CONTEXT)
    }

    /// Firma un mensaje utilizando una etiqueta de contexto explícita para separación de dominio (max 255 bytes).
    pub fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Falcon1024Signature, PqcError> {
        let sig = self
            .inner
            .sign(message, &DomainSeparation::Context(context))
            .map_err(|_| PqcError::SigningError("Fallo al firmar con par Falcon-1024".into()))?;

        Falcon1024Signature::from_bytes(sig.to_bytes().to_vec())
    }
}

impl PqcKeyPair for Falcon1024KeyPair {
    type PublicKey = Falcon1024PublicKey;
    type SecretKey = Falcon1024SecretKey;
    type Signature = Falcon1024Signature;

    fn generate() -> Result<Self, PqcError> {
        Self::generate()
    }

    fn public_key(&self) -> &Self::PublicKey {
        &self.public_key
    }

    fn secret_key(&self) -> &Self::SecretKey {
        &self.secret_key
    }

    fn sign(&self, message: &[u8]) -> Result<Self::Signature, PqcError> {
        self.sign(message)
    }
}
