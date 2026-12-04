//! Crate rots-crypto-zk: Pruebas Zero-Knowledge STARK/DEEP-ALI sobre Goldilocks ($\mathbb{F}_p, \mathbb{F}_{p^2}$)
//! y compromisos algebraicos Poseidon2-Goldilocks.
//!
//! 100% libre de curvas elípticas (cero Ristretto255, cero Bulletproofs).

pub mod accumulator;
pub mod error;
pub mod generators;
pub mod nullifier;
pub mod pedersen;
pub mod range;
pub mod stark;

pub use accumulator::{
    hash_accumulator_node, CommitmentTree, MerkleBranch, Poseidon2CommitmentTree,
    ACCUMULATOR_TREE_DEPTH, DOMAIN_ACCUMULATOR_EMPTY, DOMAIN_ACCUMULATOR_NODE, MAX_CACHED_ROOTS,
};
pub use error::ZkError;
pub use generators::{scalar_from_u128, Scalar, DOMAIN_PEDERSEN_GENERATOR_H};
pub use nullifier::{PqcNullifier, DOMAIN_PQC_NULLIFIER};
pub use pedersen::{
    verify_transaction_balance, ExcessSignature, PedersenCommitment, PqcDualBindingCommitment,
    DOMAIN_EXCESS_SIGNATURE, DOMAIN_PQC_ZK_COMMITMENT,
};
pub use range::{BitProof, RangeProof, DEFAULT_RANGE_BITS, EXTENDED_RANGE_BITS};
pub use stark::{
    fri_prove, fri_verify, poseidon2_commit, prove_deep_air, verify_deep_air, ConfidentialSpendAir,
    ConfidentialSpendProof, ConfidentialTxAir, DeepAirProof, FriProof, GoldilocksExt2,
    GoldilocksField, RangeCommitmentAir, StarkQcProof, SPEND_MERKLE_DEPTH,
};
