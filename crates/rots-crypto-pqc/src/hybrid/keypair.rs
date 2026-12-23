//! Par de claves híbrido dual (ML-DSA-87 + Falcon-1024).

use crate::error::PqcError;
use crate::falcon::Falcon1024KeyPair;
use crate::hybrid::public_key::HybridPublicKey;
use crate::hybrid::secret_key::HybridSecretKey;
use crate::hybrid::signature::HybridPqcSignature;
use crate::mldsa::MlDsa87KeyPair;
use crate::traits::PqcKeyPair;

struct HybridKeyPairInner {
    mldsa_kp: MlDsa87KeyPair,
    falcon_kp: Falcon1024KeyPair,
    public_key: HybridPublicKey,
    secret_key: HybridSecretKey,
}

/// Par de claves dual que gestiona tanto una instancia de ML-DSA-87 como de Falcon-1024.
pub struct HybridKeyPair {
    inner: Box<HybridKeyPairInner>,
}

impl HybridKeyPair {
    /// Genera un nuevo par de claves híbridas con máxima seguridad NIST Nivel V.
    pub fn generate() -> Result<Self, PqcError> {
        let mldsa_kp = MlDsa87KeyPair::generate()?;
        let falcon_kp = Falcon1024KeyPair::generate()?;
        let public_key = HybridPublicKey::new(
            mldsa_kp.public_key().clone(),
            falcon_kp.public_key().clone(),
        );
        let secret_key = HybridSecretKey::new(
            mldsa_kp.secret_key().clone(),
            falcon_kp.secret_key().clone(),
        );
        Ok(Self {
            inner: Box::new(HybridKeyPairInner {
                mldsa_kp,
                falcon_kp,
                public_key,
                secret_key,
            }),
        })
    }

    /// Genera un par de claves híbrido de forma determinista a partir de una semilla maestra,
    /// derivando sub-semillas separadas por dominio para evitar colisión con esquemas standalone (AUD7-A01).
    pub fn generate_from_seed(seed: &[u8]) -> Result<Self, PqcError> {
        let mldsa_subseed = zeroize::Zeroizing::new(crate::seed::derive_subseed(
            "ROTS-HYBRID-MLDSA87-KEYGEN-V1",
            seed,
        ));
        let falcon_subseed = zeroize::Zeroizing::new(crate::seed::derive_subseed(
            "ROTS-HYBRID-FALCON1024-KEYGEN-V1",
            seed,
        ));
        let mldsa_kp = MlDsa87KeyPair::generate_from_seed(&*mldsa_subseed)?;
        let falcon_kp = Falcon1024KeyPair::generate_from_seed(&*falcon_subseed)?;
        let public_key = HybridPublicKey::new(
            mldsa_kp.public_key().clone(),
            falcon_kp.public_key().clone(),
        );
        let secret_key = HybridSecretKey::new(
            mldsa_kp.secret_key().clone(),
            falcon_kp.secret_key().clone(),
        );
        Ok(Self {
            inner: Box::new(HybridKeyPairInner {
                mldsa_kp,
                falcon_kp,
                public_key,
                secret_key,
            }),
        })
    }

    /// Retorna una referencia a la clave pública compuesta.
    #[inline]
    pub fn public_key(&self) -> &HybridPublicKey {
        &self.inner.public_key
    }

    /// Retorna una referencia a la clave privada compuesta.
    #[inline]
    pub fn secret_key(&self) -> &HybridSecretKey {
        &self.inner.secret_key
    }

    /// Retorna una referencia al par de claves ML-DSA-87.
    #[inline]
    pub fn mldsa_keypair(&self) -> &MlDsa87KeyPair {
        &self.inner.mldsa_kp
    }

    /// Retorna una referencia al par de claves Falcon-1024.
    #[inline]
    pub fn falcon_keypair(&self) -> &Falcon1024KeyPair {
        &self.inner.falcon_kp
    }

    /// Firma un mensaje con ambos algoritmos criptográficos, produciendo una firma híbrida fuertemente tipada.
    pub fn sign(&self, message: &[u8]) -> Result<HybridPqcSignature, PqcError> {
        let mldsa_sig = self
            .inner
            .mldsa_kp
            .sign_with_context(message, crate::mldsa::MLDSA_DOMAIN_HYBRID)?;
        let falcon_sig = self
            .inner
            .falcon_kp
            .sign_with_context(message, crate::falcon::FALCON_DOMAIN_HYBRID)?;

        Ok(HybridPqcSignature::new(mldsa_sig, falcon_sig))
    }
}

impl PqcKeyPair for HybridKeyPair {
    type PublicKey = HybridPublicKey;
    type SecretKey = HybridSecretKey;
    type Signature = HybridPqcSignature;

    fn generate() -> Result<Self, PqcError> {
        Self::generate()
    }

    fn public_key(&self) -> &Self::PublicKey {
        &self.inner.public_key
    }

    fn secret_key(&self) -> &Self::SecretKey {
        &self.inner.secret_key
    }

    fn sign(&self, message: &[u8]) -> Result<Self::Signature, PqcError> {
        self.sign(message)
    }
}
