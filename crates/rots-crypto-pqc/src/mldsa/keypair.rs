//! Par de claves ML-DSA-87 (NIST FIPS 204 Nivel 5).

use fips204::ml_dsa_87;

use crate::error::PqcError;
use crate::mldsa::public_key::MlDsa87PublicKey;
use crate::mldsa::secret_key::MlDsa87SecretKey;
use crate::mldsa::signature::MlDsa87Signature;
use crate::traits::PqcKeyPair;

/// Par de claves post-cuánticas ML-DSA-87.
#[derive(Clone)]
pub struct MlDsa87KeyPair {
    public_key: MlDsa87PublicKey,
    secret_key: MlDsa87SecretKey,
}

impl MlDsa87KeyPair {
    /// Genera un nuevo par de claves ML-DSA-87 utilizando entropía del sistema operativo.
    pub fn generate() -> Result<Self, PqcError> {
        let (pk, sk) = ml_dsa_87::try_keygen()
            .map_err(|e| PqcError::KeyGenerationError(e.to_string()))?;

        Ok(Self {
            public_key: MlDsa87PublicKey::from_inner(pk),
            secret_key: MlDsa87SecretKey::from_inner(sk),
        })
    }

    /// Genera un par de claves ML-DSA-87 de forma 100% determinista a partir de una semilla maestra.
    pub fn generate_from_seed(seed: &[u8]) -> Result<Self, PqcError> {
        let mut rng = crate::seed::DeterministicXofRng::new("ROTS-MLDSA87-KEYGEN-V1", seed);
        let (pk, sk) = ml_dsa_87::try_keygen_with_rng(&mut rng)
            .map_err(|e| PqcError::KeyGenerationError(e.to_string()))?;

        Ok(Self {
            public_key: MlDsa87PublicKey::from_inner(pk),
            secret_key: MlDsa87SecretKey::from_inner(sk),
        })
    }

    /// Construye un par de claves a partir de sus componentes pública y privada ya inicializados.
    pub fn from_parts(public_key: MlDsa87PublicKey, secret_key: MlDsa87SecretKey) -> Self {
        Self {
            public_key,
            secret_key,
        }
    }

    /// Retorna una referencia a la clave pública.
    #[inline]
    pub fn public_key(&self) -> &MlDsa87PublicKey {
        &self.public_key
    }

    /// Retorna una referencia a la clave privada.
    #[inline]
    pub fn secret_key(&self) -> &MlDsa87SecretKey {
        &self.secret_key
    }

    /// Firma un mensaje produciendo una firma fuertemente tipada.
    #[inline]
    pub fn sign(&self, message: &[u8]) -> Result<MlDsa87Signature, PqcError> {
        self.secret_key.sign_message(message)
    }

    /// Firma un mensaje con un contexto FIPS 204 explícito (AUD7-A01).
    #[inline]
    pub fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<MlDsa87Signature, PqcError> {
        self.secret_key.sign_message_with_context(message, context)
    }
}

impl PqcKeyPair for MlDsa87KeyPair {
    type PublicKey = MlDsa87PublicKey;
    type SecretKey = MlDsa87SecretKey;
    type Signature = MlDsa87Signature;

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
