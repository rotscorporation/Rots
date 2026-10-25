//! Crate rots-crypto-threshold: Criptografía por umbral para mempool a ciegas y resistencia anti-MEV en ROTS.
//!
//! Implementa una arquitectura criptográfica híbrida post-cuántica:
//! - Generación de claves distribuidas (DKG) y Verifiable Secret Sharing (VSS) de Feldman.
//! - Cifrado por umbral híbrido Post-Cuántico (NIST FIPS 203 ML-KEM-1024 + Ristretto255 ElGamal).
//!   Garantiza seguridad IND-CCA2 resistente a computación cuántica: incluso si el algoritmo
//!   de Shor resuelve el logaritmo discreto sobre Ristretto255, la confidencialidad de la
//!   mempool permanece protegida por reticulados (Module-LWE).
//! - Cuotas de descifrado parciales con pruebas de conocimiento cero DLEQ (Chaum-Pedersen) contra trampas de validadores.
//! - Reconstrucción de secretos y descifrado de transacciones por interpolación de Lagrange tras sellar el bloque en BFT.

pub mod decryption;
pub mod dkg;
pub mod encryption;
pub mod error;
pub mod scalar;

pub use decryption::{DecryptionCombiner, DecryptionShare, DleqProof, PqcHybridDecryptionCombiner};
pub use dkg::{FeldmanVss, Polynomial, PrivateShare, ThresholdKeySet};
pub use encryption::{
    PqcHybridThresholdCiphertext, PqcHybridThresholdEncryptor, ThresholdCiphertext,
    ThresholdEncryptor,
};
pub use error::ThresholdError;
pub use scalar::lagrange_coefficient;
