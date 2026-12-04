//! Pruebas de rango Zero-Knowledge 100% post-cuánticas con cierre criptográfico in-circuit AIR:
//!
//! Demuestra **dentro del propio STARK** (DEEP-ALI + FRI sobre $\mathbb{F}_{p^2}$) que:
//! 1. Los bits $b_i \in \{0, 1\}$ reconstruyen 4 limbs de 32 bits sin *wrap-around* en Goldilocks.
//! 2. Todos los bits por encima de `num_bits` son cero ($v \in [0, 2^{\text{num\_bits}}-1]$).
//! 3. Los 4 limbs reconstruidos, junto con el factor de cegado secreto $r \in \mathbb{F}_p^4$,
//!    atraviesan la permutación completa Poseidon2-Goldilocks ($t=12, R_F=8, R_P=22$) y
//!    coinciden en frontera con el `PedersenCommitment` público.

use rand_core::{CryptoRng, RngCore};

use crate::error::ZkError;
use crate::generators::Scalar;
use crate::pedersen::commitment::PedersenCommitment;
use crate::stark::air_deep::{prove_deep_air, verify_deep_air, DeepAirProof};
use crate::stark::confidential_air::RangeCommitmentAir;

pub const DEFAULT_RANGE_BITS: usize = 64;
pub const EXTENDED_RANGE_BITS: usize = 128;
pub const DOMAIN_RANGE_STARK: &[u8] = b"ROTS-RANGE-POSEIDON2-DEEP-AIR-V1";

/// Prueba de rango STARK/FRI post-cuántica con verificación in-circuit de apertura Poseidon2
/// del `PedersenCommitment` (cero curvas elípticas, cero bindings externos no verificados).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeProof {
    pub num_bits: usize,
    pub deep_proof: DeepAirProof,
}

impl RangeProof {
    /// Genera una prueba de rango STARK/DEEP-ALI de 128 bits uniformes para cualquier monto `u128`
    /// (evita filtrar si el monto supera `u64::MAX`), vinculando los bits reconstruidos al compromiso
    /// Poseidon2 dentro del propio circuito AIR.
    pub fn prove_u128<R: RngCore + CryptoRng>(
        value: u128,
        blinding: &Scalar,
        rng: &mut R,
    ) -> Result<Self, ZkError> {
        let bits = EXTENDED_RANGE_BITS;
        let commitment = PedersenCommitment::commit(value, blinding);
        Self::prove_internal(value, blinding, &commitment, bits, rng)
    }

    /// Genera una prueba de rango STARK/DEEP-ALI para un monto `u64` sobre N bits.
    pub fn prove<R: RngCore + CryptoRng>(
        value: u64,
        blinding: &Scalar,
        num_bits: usize,
        rng: &mut R,
    ) -> Result<Self, ZkError> {
        if num_bits == 0 || num_bits > 64 {
            return Err(ZkError::InvalidRangeProof(
                "El número de bits debe estar entre 1 y 64 (use prove_u128 para 128 bits)".into(),
            ));
        }
        if num_bits < 64 && value >= (1u64 << num_bits) {
            return Err(ZkError::InvalidRangeProof(
                "El valor excede el rango máximo de bits especificado".into(),
            ));
        }
        let bits = match num_bits {
            1..=8 => 8,
            9..=16 => 16,
            17..=32 => 32,
            33..=64 => 64,
            _ => {
                return Err(ZkError::InvalidRangeProof(
                    "Número de bits no soportado".into(),
                ))
            }
        };
        let commitment = PedersenCommitment::commit(value as u128, blinding);
        Self::prove_internal(value as u128, blinding, &commitment, bits, rng)
    }

    fn prove_internal<R: RngCore + CryptoRng>(
        value: u128,
        blinding: &Scalar,
        commitment: &PedersenCommitment,
        bits: usize,
        rng: &mut R,
    ) -> Result<Self, ZkError> {
        let circuit = RangeCommitmentAir::new(bits, *commitment);
        let trace = circuit.build_trace(value, blinding, rng)?;
        let deep_proof = prove_deep_air(&circuit, &trace)?;
        Ok(Self {
            num_bits: bits,
            deep_proof,
        })
    }

    /// Verifica la prueba STARK DEEP-ALI + FRI en $\mathbb{F}_{p^2}$ exigiendo explícitamente
    /// que la política de rango coincida exactamente con `expected_bits` (cierra ZK-07).
    pub fn verify_with_bits(
        &self,
        commitment: &PedersenCommitment,
        expected_bits: usize,
    ) -> Result<(), ZkError> {
        if self.num_bits != expected_bits {
            return Err(ZkError::InvalidRangeProof(format!(
                "Política de bits de RangeProof violada: esperados {expected_bits}, recibidos {}",
                self.num_bits
            )));
        }
        self.verify(commitment)
    }

    /// Verifica la prueba STARK DEEP-ALI + FRI en $\mathbb{F}_{p^2}$ demostrando in-circuit que
    /// los bits reconstruidos en rango abren exactamente al `PedersenCommitment` Poseidon2 dado.
    pub fn verify(&self, commitment: &PedersenCommitment) -> Result<(), ZkError> {
        if self.num_bits != 8
            && self.num_bits != 16
            && self.num_bits != 32
            && self.num_bits != 64
            && self.num_bits != 128
        {
            return Err(ZkError::InvalidRangeProof(
                "Rango de bits fuera de límites".into(),
            ));
        }
        let circuit = RangeCommitmentAir::new(self.num_bits, *commitment);
        verify_deep_air(&circuit, &self.deep_proof)
    }

    /// Verifica en paralelo múltiples pruebas de rango STARK exigiendo un rango de bits fijo `expected_bits` (ZK-07).
    pub fn batch_verify_with_bits(
        proofs_and_commitments: &[(&RangeProof, &PedersenCommitment)],
        expected_bits: usize,
    ) -> Result<(), ZkError> {
        for (proof, _) in proofs_and_commitments {
            if proof.num_bits != expected_bits {
                return Err(ZkError::InvalidRangeProof(format!(
                    "RangeProof en lote viola política de {expected_bits} bits (recibido {})",
                    proof.num_bits
                )));
            }
        }
        Self::batch_verify(proofs_and_commitments)
    }

    /// Verifica en paralelo múltiples pruebas de rango STARK con concurrencia acotada al número de núcleos.
    pub fn batch_verify(
        proofs_and_commitments: &[(&RangeProof, &PedersenCommitment)],
    ) -> Result<(), ZkError> {
        if proofs_and_commitments.is_empty() {
            return Ok(());
        }
        if proofs_and_commitments.len() < 4 {
            for (proof, comm) in proofs_and_commitments {
                proof.verify(comm)?;
            }
            return Ok(());
        }
        let max_workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(proofs_and_commitments.len());
        let chunk_size = proofs_and_commitments.len().div_ceil(max_workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = proofs_and_commitments
                .chunks(chunk_size)
                .map(|chunk| {
                    s.spawn(move || -> Result<(), ZkError> {
                        for (p, c) in chunk {
                            p.verify(c)?;
                        }
                        Ok(())
                    })
                })
                .collect();
            for h in handles {
                h.join().map_err(|_| {
                    ZkError::InvalidRangeProof("Fallo de hilo en batch_verify".into())
                })??;
            }
            Ok(())
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let air_bytes = self.deep_proof.to_bytes();
        let mut buf = Vec::with_capacity(4 + 4 + air_bytes.len());
        buf.extend_from_slice(&(self.num_bits as u32).to_le_bytes());
        buf.extend_from_slice(&(air_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&air_bytes);
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() < 8 {
            return Err(ZkError::Serialization(
                "Longitud insuficiente para RangeProof STARK".into(),
            ));
        }
        let num_bits = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let air_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        let end = 8usize
            .checked_add(air_len)
            .ok_or_else(|| ZkError::Serialization("Desbordamiento en RangeProof".into()))?;
        if bytes.len() != end {
            return Err(ZkError::Serialization(
                "DeepAirProof truncado o con bytes residuales en RangeProof".into(),
            ));
        }
        let deep_proof = DeepAirProof::from_bytes(&bytes[8..end])?;
        Ok(Self {
            num_bits,
            deep_proof,
        })
    }
}

/// Alias de compatibilidad para código legado que referencie `BitProof`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitProof(pub [u8; 64]);
