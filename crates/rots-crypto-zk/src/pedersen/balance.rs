//! Prueba STARK/DEEP-ALI unificada de conservación exacta de balance monetario (`ConfidentialTxAir`).
//!
//! Verifica **dentro del propio STARK** (sin curvas elípticas y sin *wrap-around* módulo $p$):
//! 1. La apertura Poseidon2-Goldilocks de TODOS los `input_commitments` y `output_commitments`.
//! 2. El rango de 128 bits (4 limbs de 32 bits) de cada entrada y salida.
//! 3. La conservación exacta en $\mathbb{Z}$: $\sum v_{\text{in}} = \sum v_{\text{out}} + \text{fee}$
//!    mediante aritmética de limbs de 32 bits y *carries* acotados por bits booleanos.

use rand_core::OsRng;

use crate::error::ZkError;
use crate::generators::Scalar;
use crate::pedersen::commitment::PedersenCommitment;
use crate::stark::air_deep::{prove_deep_air, verify_deep_air, DeepAirProof};
use crate::stark::confidential_air::ConfidentialTxAir;

pub const DOMAIN_EXCESS_SIGNATURE: &[u8] = b"ROTS-CONFIDENTIAL-TX-DEEP-AIR-V1";

/// Prueba Zero-Knowledge STARK/DEEP-ALI de conservación exacta de balance monetario y apertura
/// in-circuit de todos los compromisos de entrada y salida.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcessSignature {
    pub deep_proof: DeepAirProof,
}

impl ExcessSignature {
    /// Genera la prueba STARK `ConfidentialTxAir` para entradas, salidas, factores de cegado,
    /// comisión explícita y mensaje (`sighash`).
    pub fn sign_balance(
        input_commitments: &[PedersenCommitment],
        output_commitments: &[PedersenCommitment],
        explicit_fee: u128,
        input_values: &[u128],
        input_blindings: &[Scalar],
        output_values: &[u128],
        output_blindings: &[Scalar],
        message: &[u8],
    ) -> Result<Self, ZkError> {
        let circuit = ConfidentialTxAir::new(
            input_commitments.to_vec(),
            output_commitments.to_vec(),
            explicit_fee,
            message.to_vec(),
        )?;
        let mut rng = OsRng;
        let trace = circuit.build_trace(
            input_values,
            input_blindings,
            output_values,
            output_blindings,
            &mut rng,
        )?;
        let deep_proof = prove_deep_air(&circuit, &trace).map_err(|_| ZkError::BalanceMismatch)?;
        Ok(Self { deep_proof })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let air_bytes = self.deep_proof.to_bytes();
        let mut buf = Vec::with_capacity(4 + air_bytes.len());
        buf.extend_from_slice(&(air_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&air_bytes);
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() < 4 {
            return Err(ZkError::Serialization(
                "ExcessSignature STARK truncado".into(),
            ));
        }
        let air_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let end = 4usize
            .checked_add(air_len)
            .ok_or_else(|| ZkError::Serialization("Desbordamiento en ExcessSignature".into()))?;
        if bytes.len() != end {
            return Err(ZkError::Serialization(
                "DeepAirProof truncado o con bytes residuales en ExcessSignature".into(),
            ));
        }
        let deep_proof = DeepAirProof::from_bytes(&bytes[4..end])?;
        Ok(Self { deep_proof })
    }
}

/// Verifica la prueba STARK `ConfidentialTxAir` de apertura de compromisos y conservación exacta
/// de balance monetario en $\mathbb{Z}$ vinculada a `message` (`sighash`).
pub fn verify_transaction_balance(
    input_commitments: &[PedersenCommitment],
    output_commitments: &[PedersenCommitment],
    explicit_fee: u128,
    excess_sig: &ExcessSignature,
    message: &[u8],
) -> Result<(), ZkError> {
    let circuit = ConfidentialTxAir::new(
        input_commitments.to_vec(),
        output_commitments.to_vec(),
        explicit_fee,
        message.to_vec(),
    )?;
    verify_deep_air(&circuit, &excess_sig.deep_proof).map_err(|_| ZkError::BalanceMismatch)
}
