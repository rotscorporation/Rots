//! Submódulo para el esquema de firmas ML-DSA-87 (NIST FIPS 204 Nivel 5).

pub mod keypair;
pub mod public_key;
pub mod secret_key;
pub mod signature;

/// Contexto FIPS 204 por defecto para firmas ML-DSA-87 standalone (AUD7-A01).
pub const MLDSA_DEFAULT_CONTEXT: &[u8] = b"rots-tx-mldsa87-v1";
/// Contexto FIPS 204 exclusivo para el componente ML-DSA-87 dentro de firmas híbridas (AUD7-A01).
pub const MLDSA_DOMAIN_HYBRID: &[u8] = b"rots-hybrid-mldsa87-v1";

pub use keypair::MlDsa87KeyPair;
pub use public_key::MlDsa87PublicKey;
pub use secret_key::MlDsa87SecretKey;
pub use signature::MlDsa87Signature;
