//! Módulo de cifrado por umbral 100% post-cuántico (ML-KEM-1024 + Shamir F_p).

pub mod ciphertext;
pub mod encryptor;
pub mod pqc_hybrid;

pub use ciphertext::{EncapsulatedThresholdShare, ThresholdCiphertext, AUTH_TAG_SIZE};
pub use encryptor::{ThresholdEncryptor, KDF_CONTEXT_THRESHOLD};
pub use pqc_hybrid::{
    PqcHybridThresholdCiphertext, PqcHybridThresholdEncryptor, KDF_CONTEXT_PQC_HYBRID,
};
