//! Crate rots-crypto-zk: Compromisos de Pedersen homomórficos, conservación de saldo y pruebas de rango en ROTS.
//!
//! Implementa una arquitectura criptográfica con resistencia post-cuántica:
//! - Generadores ortogonales $G$ (base de valores) y $H$ (NUMS para factores de cegado).
//! - Compromisos de Pedersen aditivamente homomórficos: $C = v \cdot G + r \cdot H$ con ocultamiento
//!   estadísticamente perfecto (Information-Theoretic Hiding, inmune al algoritmo de Shor).
//! - Compromisos híbridos de doble vinculación (`PqcDualBindingCommitment`): combinan Pedersen con
//!   un hash BLAKE3-512 incondicionalmente resistente a colisiones cuánticas (256 bits de seguridad
//!   post-cuántica bajo el algoritmo de Grover), imposibilitando la falsificación de aperturas incluso
//!   si Shor rompe el logaritmo discreto.
//! - Verificación de conservación de saldo monetario sin revelar montos mediante firmas de exceso Schnorr.
//! - Pruebas de rango Zero-Knowledge (Range Proofs) que garantizan $v \in [0, 2^{N}-1]$ sin valores negativos.

pub mod error;
pub mod generators;
pub mod pedersen;
pub mod range;

pub use error::ZkError;
pub use generators::{blinding_generator, value_generator, DOMAIN_PEDERSEN_GENERATOR_H};
pub use pedersen::{
    verify_transaction_balance, ExcessSignature, PedersenCommitment, PqcDualBindingCommitment,
    DOMAIN_EXCESS_SIGNATURE, DOMAIN_PQC_ZK_COMMITMENT,
};
pub use range::{BitProof, RangeProof, DEFAULT_RANGE_BITS};
