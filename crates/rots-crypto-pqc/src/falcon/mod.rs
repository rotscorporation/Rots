//! Submódulo para el esquema de firmas Falcon-1024 / FN-DSA-1024 (NIST Nivel 5).

pub mod keypair;
pub mod public_key;
pub mod secret_key;
pub mod signature;

/// Etiqueta de contexto por defecto para separación de dominio en firmas Falcon-1024 (TX / uso general).
pub const FALCON_DEFAULT_CONTEXT: &[u8] = b"rots-tx-falcon1024-v1";
/// Etiqueta de contexto específica para votos de consenso BFT en Falcon-1024.
pub const FALCON_DOMAIN_BFT_VOTE: &[u8] = b"rots-bft-vote";
/// Etiqueta de contexto específica para el componente Falcon-1024 dentro de firmas híbridas.
pub const FALCON_DOMAIN_HYBRID: &[u8] = b"rots-hybrid-falcon1024-v1";

pub use keypair::Falcon1024KeyPair;
pub use public_key::Falcon1024PublicKey;
pub use secret_key::Falcon1024SecretKey;
pub use signature::Falcon1024Signature;
