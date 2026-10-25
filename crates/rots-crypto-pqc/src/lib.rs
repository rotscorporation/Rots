//! Crate rots-crypto-pqc: Firmas digitales post-cuánticas militares basadas en retículos para ROTS.

pub mod error;
pub mod falcon;
pub mod hybrid;
pub mod mldsa;
pub mod scheme;
pub mod traits;

pub use error::PqcError;
pub use falcon::{
    Falcon1024KeyPair, Falcon1024PublicKey, Falcon1024SecretKey, Falcon1024Signature,
    FALCON_DEFAULT_CONTEXT, FALCON_DOMAIN_BFT_VOTE,
};
pub use hybrid::{HybridKeyPair, HybridPqcSignature, HybridPublicKey};
pub use mldsa::{MlDsa87KeyPair, MlDsa87PublicKey, MlDsa87SecretKey, MlDsa87Signature};
pub use scheme::{verify_pqc_signature, PqcScheme};
pub use traits::{PqcKeyPair, PqcPublicKey, PqcSecretKey, PqcSignature};
