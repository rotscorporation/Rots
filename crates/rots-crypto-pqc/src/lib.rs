//! Crate rots-crypto-pqc: Firmas digitales post-cuánticas militares basadas en retículos para ROTS.

pub mod error;
pub mod falcon;
pub mod hybrid;
pub mod kem;
pub mod mldsa;
pub mod scheme;
pub mod seed;
pub mod traits;

pub use error::PqcError;
pub use falcon::{
    Falcon1024KeyPair, Falcon1024PublicKey, Falcon1024SecretKey, Falcon1024Signature,
    FALCON_DEFAULT_CONTEXT, FALCON_DOMAIN_BFT_VOTE,
};
pub use hybrid::{HybridKeyPair, HybridPqcSignature, HybridPublicKey};
pub use kem::{
    compute_pqc_commitment, decaps_stealth, decrypt_stealth_payload,
    derive_stealth_amount_cipher_key, derive_stealth_one_time_key, derive_stealth_rho,
    encaps_stealth, encrypt_stealth_payload, PqcEncapsulationResult, PqcKemKeyPair,
    PqcStealthAddress, DOMAIN_PQC_AMOUNT_CIPHER, DOMAIN_PQC_COMMITMENT, DOMAIN_PQC_RHO,
    DOMAIN_PQC_STEALTH_KEY, ENCRYPTED_PAYLOAD_SIZE, ML_KEM_1024_CIPHERTEXT_SIZE,
    ML_KEM_1024_PUBLIC_KEY_SIZE, ML_KEM_1024_SECRET_KEY_SIZE, PAYLOAD_AUTH_TAG_SIZE,
    SHARED_SECRET_SIZE,
};
pub use mldsa::{MlDsa87KeyPair, MlDsa87PublicKey, MlDsa87SecretKey, MlDsa87Signature};
pub use scheme::{verify_pqc_signature, PqcScheme};
pub use traits::{PqcKeyPair, PqcPublicKey, PqcSecretKey, PqcSignature};
