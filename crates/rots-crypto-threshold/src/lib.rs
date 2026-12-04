//! Crate rots-crypto-threshold: Criptografía por umbral 100% post-cuántica para mempool a ciegas en ROTS.
//!
//! Implementa una arquitectura libre de curvas elípticas:
//! - Cuerpo finito primo $\mathbb{F}_p$ ($p = 2^{255}-19$) en tiempo constante.
//! - Shamir Secret Sharing verificable con compromisos BLAKE3-512.
//! - Encapsulación individual de cuotas con ML-KEM-1024 (NIST FIPS 203).
//! - Cifrado simétrico autenticado BLAKE3-XOF AEAD.

pub mod decryption;
pub mod dkg;
pub mod encryption;
pub mod error;
pub mod field;
pub mod scalar;

pub use decryption::{DecryptionCombiner, DecryptionShare, DleqProof, PqcHybridDecryptionCombiner};
pub use dkg::{
    DistributedPrivateShare, DkgComplaint, DkgParticipant, DkgRevealedShare,
    DkgRound1Contribution, DkgRound2Package, FeldmanVss, Polynomial, PrivateShare,
    ThresholdKeySet,
};
pub use encryption::{
    EncapsulatedThresholdShare, PqcHybridThresholdCiphertext, PqcHybridThresholdEncryptor,
    ThresholdCiphertext, ThresholdEncryptor,
};
pub use error::ThresholdError;
pub use field::FieldElement;
pub use scalar::lagrange_coefficient;
