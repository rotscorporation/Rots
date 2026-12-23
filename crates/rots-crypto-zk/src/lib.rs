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
pub mod xmss;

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
    batch_sig_perms_per_signature, build_receipt_witnesses, poseidon2_commit, prove_deep_air,
    verify_deep_air, BatchProofPayload, BatchSigAir, BatchSigProverBackend, BatchSigPublicItem,
    BatchSignatureProof, ConfidentialSpendAir, ConfidentialSpendProof, ConfidentialTxAir,
    DeepAirProof, GoldilocksExt2, GoldilocksField, NativeGoldilocksBackend, RangeCommitmentAir,
    ReceiptBatchStarkProof, ReceiptInclusionWitness, StarkQcProof, BATCH_SIG_PROOF_PLONKY3_MAGIC,
    RECEIPT_BATCH_STARK_MAGIC, SPEND_MERKLE_DEPTH,
};
#[deprecated(note = "FRI legado sobre F_p (<64 bits, sin PoW). Usar fri_ext2 / prove_deep_air / verify_deep_air.")]
#[allow(deprecated)]
pub use stark::{fri_prove, fri_verify, FriProof};
#[cfg(feature = "plonky3-prover")]
pub use stark::ReceiptBatchAir;
pub use xmss::{
    wots_message_digits, wots_verify_target_sum_digits, XmssDigest, XmssKeyPair, XmssPubSeed,
    XmssPublicKey, XmssSecretState, XmssSignature, WOTS_LEN, WOTS_MAX_STEP, WOTS_TARGET_SUM,
    WOTS_VERIFY_STEPS, WOTS_W, XMSS_DEFAULT_HEIGHT, XMSS_MAX_HEIGHT, XMSS_MIN_HEIGHT,
};
