//! Subsistema STARK / FRI sobre cuerpo Goldilocks ($\mathbb{F}_p$ y $\mathbb{F}_{p^2}$),
//! Poseidon2-Goldilocks y motor DEEP-ALI multi-columna (100% libre de curvas elípticas).

pub mod air;
pub mod air_deep;
pub mod confidential_air;
pub mod fri;
pub mod fri_ext2;
pub mod goldilocks;
pub mod poseidon2;
pub mod qc_stark;

pub use air::{
    eval_lagrange_basis, prove_air_quotient, verify_air_quotient, AirQueryOpening,
    AirQuotientProof,
};
pub use air_deep::{
    prove_deep_air, verify_deep_air, DeepAirCircuit, DeepAirProof, DeepQueryOpening,
    DEEP_AIR_BLOWUP, DEEP_AIR_NUM_QUERIES,
};
pub use confidential_air::{
    ConfidentialSpendAir, ConfidentialSpendProof, ConfidentialTxAir, RangeCommitmentAir,
    SPEND_MERKLE_DEPTH,
};
pub use fri::{fri_prove, fri_verify, FriProof, FriQuery, FriQueryStep};
pub use fri_ext2::{FriExt2LayerStep, FriExt2Proof, StarkTranscript};
pub use goldilocks::{
    eval_base_poly_at_ext2, eval_ext2_poly_at_ext2, eval_lagrange_at_ext2, evaluate_coset_base,
    evaluate_coset_ext2, evaluate_polynomial_domain, interpolate_coset_ext2, interpolate_domain,
    ntt, ntt_ext2, GoldilocksExt2, GoldilocksField, GOLDILOCKS_GENERATOR, GOLDILOCKS_MODULUS,
};
pub use poseidon2::{
    poseidon2_commit, poseidon2_commit_initial_state, poseidon2_constants, poseidon2_permute,
    poseidon2_trace_rows, scalar_to_field_limbs, u128_to_limbs32, POSEIDON2_DOMAIN_COMMIT,
    POSEIDON2_WIDTH,
};
pub use qc_stark::StarkQcProof;
