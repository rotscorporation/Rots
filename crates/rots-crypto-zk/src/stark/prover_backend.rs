//! Abstracción de backends de proving STARK (`BatchSigProverBackend`) para agregación de firmas XMSS.
//!
//! - `NativeGoldilocksBackend`: motor propio sobre Goldilocks ($\mathbb{F}_p / \mathbb{F}_{p^2}$),
//!   cero dependencias externas, portable y compatible con `wasm32`.
//! - `Plonky3KoalaBearBackend` (feature `plonky3-prover`): motor vectorizado de 31 bits sobre
//!   `KoalaBear` ($p = 2^{31} - 2^{24} + 1$) con extensión cuártica $\mathbb{F}_{p^4}$ (124 bits),
//!   `Radix2DitParallel` y SIMD AVX2/AVX-512/NEON.

use crate::error::ZkError;
use crate::stark::batch_sig_air::{BatchSigAir, BatchSigPublicItem, BatchSignatureProof};
use crate::xmss::XmssSignature;

/// Trait unificado de prover/verifier STARK para lotes de firmas `Poseidon2-XMSS`.
pub trait BatchSigProverBackend {
    type Proof;

    /// Nombre legible del backend activo.
    fn backend_name(&self) -> &'static str;

    /// Genera una prueba STARK agregada para el lote `(items, signatures)`.
    fn prove_batch(
        &self,
        items: Vec<BatchSigPublicItem>,
        signatures: &[XmssSignature],
    ) -> Result<Self::Proof, ZkError>;

    /// Verifica una prueba STARK agregada contra las entradas públicas `items`.
    fn verify_batch(
        &self,
        items: Vec<BatchSigPublicItem>,
        proof: &Self::Proof,
    ) -> Result<(), ZkError>;
}

/// Backend nativo Goldilocks ($\mathbb{F}_p / \mathbb{F}_{p^2}$), portable y compatible con `wasm32`.
#[derive(Copy, Clone, Debug, Default)]
pub struct NativeGoldilocksBackend;

impl BatchSigProverBackend for NativeGoldilocksBackend {
    type Proof = BatchSignatureProof;

    fn backend_name(&self) -> &'static str {
        "NativeGoldilocksBackend (64-bit Goldilocks F_p^2, portable/wasm32)"
    }

    fn prove_batch(
        &self,
        items: Vec<BatchSigPublicItem>,
        signatures: &[XmssSignature],
    ) -> Result<Self::Proof, ZkError> {
        BatchSigAir::prove_native_goldilocks(items, signatures)
    }

    fn verify_batch(
        &self,
        items: Vec<BatchSigPublicItem>,
        proof: &Self::Proof,
    ) -> Result<(), ZkError> {
        BatchSigAir::verify(items, proof)
    }
}

#[cfg(feature = "plonky3-prover")]
mod plonky3_koala {
    use p3_challenger::DuplexChallenger;
    use p3_commit::ExtensionMmcs;
    use p3_dft::Radix2DitParallel;
    use p3_field::extension::BinomialExtensionField;
    use p3_field::Field;
    use p3_fri::TwoAdicFriPcs;
    use p3_koala_bear::{KoalaBear, Poseidon2KoalaBear};
    use p3_merkle_tree::MerkleTreeMmcs;
    use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
    use p3_uni_stark::{Proof, StarkConfig};

    use super::BatchSigProverBackend;
    use crate::error::ZkError;
    use crate::stark::batch_sig_air::BatchSigPublicItem;
    use crate::xmss::XmssSignature;

    pub type KoalaVal = KoalaBear;
    pub type KoalaPerm = Poseidon2KoalaBear<16>;
    pub type KoalaHash = PaddingFreeSponge<KoalaPerm, 16, 8, 8>;
    pub type KoalaCompress = TruncatedPermutation<KoalaPerm, 2, 8, 16>;
    pub type KoalaValMmcs = MerkleTreeMmcs<
        <KoalaVal as Field>::Packing,
        <KoalaVal as Field>::Packing,
        KoalaHash,
        KoalaCompress,
        2,
        8,
    >;
    /// Extensión cuártica $\mathbb{F}_{p^4}$ sobre KoalaBear ($4 \times 31 = 124$ bits de seguridad).
    pub type KoalaChallenge = BinomialExtensionField<KoalaVal, 4>;
    pub type KoalaChallengeMmcs = ExtensionMmcs<KoalaVal, KoalaChallenge, KoalaValMmcs>;
    pub type KoalaChallenger = DuplexChallenger<KoalaVal, KoalaPerm, 16, 8>;
    pub type KoalaDft = Radix2DitParallel<KoalaVal>;
    pub type KoalaPcs = TwoAdicFriPcs<KoalaVal, KoalaDft, KoalaValMmcs, KoalaChallengeMmcs>;
    pub type KoalaStarkConfig = StarkConfig<KoalaPcs, KoalaChallenge, KoalaChallenger>;

    /// Prueba STARK generada por `Plonky3KoalaBearBackend` sobre KoalaBear ($\mathbb{F}_{p^4}$).
    /// Mantenida solo por compatibilidad de tipos mientras el backend permanece bloqueado (AUD7-B03).
    pub struct Plonky3KoalaBatchProof {
        pub batch_size: u32,
        pub trace_len: usize,
        pub stark_proof: Proof<KoalaStarkConfig>,
    }

    impl Plonky3KoalaBatchProof {
        /// Serializa la prueba STARK de Plonky3 KoalaBear a bytes canónicos (`postcard`).
        pub fn stark_proof_to_bytes(&self) -> Result<Vec<u8>, ZkError> {
            postcard::to_allocvec(&self.stark_proof).map_err(|e| {
                ZkError::Serialization(format!("Error serializando Plonky3KoalaBatchProof: {e}"))
            })
        }

        /// Deserializa la prueba STARK de Plonky3 KoalaBear desde bytes canónicos (`postcard`).
        pub fn from_parts(
            batch_size: u32,
            trace_len: usize,
            proof_bytes: &[u8],
        ) -> Result<Self, ZkError> {
            let stark_proof: Proof<KoalaStarkConfig> =
                postcard::from_bytes(proof_bytes).map_err(|e| {
                    ZkError::Serialization(format!(
                        "Error deserializando Plonky3KoalaBatchProof: {e}"
                    ))
                })?;
            Ok(Self {
                batch_size,
                trace_len,
                stark_proof,
            })
        }
    }

    /// Backend de alto rendimiento de 31 bits basado en `Plonky3` sobre `KoalaBear` ($\mathbb{F}_{p^4}$).
    #[derive(Copy, Clone, Debug, Default)]
    pub struct Plonky3KoalaBearBackend;

    impl BatchSigProverBackend for Plonky3KoalaBearBackend {
        type Proof = Plonky3KoalaBatchProof;

        fn backend_name(&self) -> &'static str {
            "Plonky3KoalaBearBackend (31-bit KoalaBear F_p^4 124b, AVX2/AVX-512/NEON)"
        }

        fn prove_batch(
            &self,
            _items: Vec<BatchSigPublicItem>,
            _signatures: &[XmssSignature],
        ) -> Result<Self::Proof, ZkError> {
            // AUD5-B01: Bloquear también prove_batch en consistencia con verify_batch mientras
            // KoalaBatchSigAir no verifique WOTS+/XMSS in-circuit.
            Err(ZkError::InvalidSignature(
                "Plonky3KoalaBearBackend deshabilitado por seguridad: use NativeGoldilocksBackend".into(),
            ))
        }

        fn verify_batch(
            &self,
            _items: Vec<BatchSigPublicItem>,
            _proof: &Self::Proof,
        ) -> Result<(), ZkError> {
            // R2-A03: Plonky3KoalaBearBackend no verifica WOTS+/XMSS in-circuit y queda
            // bloqueado incondicionalmente para impedir falsificación de firmas.
            Err(ZkError::InvalidSignature(
                "Plonky3KoalaBearBackend deshabilitado por seguridad: use NativeGoldilocksBackend".into(),
            ))
        }
    }
}

#[cfg(feature = "plonky3-prover")]
pub use plonky3_koala::{Plonky3KoalaBatchProof, Plonky3KoalaBearBackend};
