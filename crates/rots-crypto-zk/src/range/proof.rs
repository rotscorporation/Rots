//! Prueba de rango Zero-Knowledge para garantizar que $v \in [0, 2^{N}-1]$ sin valores negativos.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use rand_core::{CryptoRng, RngCore};

use crate::error::ZkError;
use crate::generators::{blinding_generator, value_generator};
use crate::pedersen::commitment::PedersenCommitment;

/// Número predeterminado de bits para las pruebas de rango de transacciones (64 bits).
pub const DEFAULT_RANGE_BITS: usize = 64;

/// Prueba de que un compromiso individual representa un bit booleano $b \in \{0, 1\}$:
/// Demuestra que $C_i = r_i \cdot H$ (caso $b=0$) O BIEN $C_i - G = r_i \cdot H$ (caso $b=1$).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitProof {
    /// Desafíos simulados o reales (c_0, c_1).
    pub c0: [u8; 32],
    pub c1: [u8; 32],
    /// Respuestas simuladas o reales (s_0, s_1).
    pub s0: [u8; 32],
    pub s1: [u8; 32],
}

impl BitProof {
    /// Serializa la prueba de bit a un arreglo de 128 bytes.
    pub fn to_bytes(&self) -> [u8; 128] {
        let mut buf = [0u8; 128];
        buf[0..32].copy_from_slice(&self.c0);
        buf[32..64].copy_from_slice(&self.c1);
        buf[64..96].copy_from_slice(&self.s0);
        buf[96..128].copy_from_slice(&self.s1);
        buf
    }

    /// Deserializa la prueba de bit a partir de 128 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() < 128 {
            return Err(ZkError::Serialization(
                "Longitud insuficiente para BitProof (requerido 128 bytes)".into(),
            ));
        }
        let mut c0 = [0u8; 32];
        let mut c1 = [0u8; 32];
        let mut s0 = [0u8; 32];
        let mut s1 = [0u8; 32];
        c0.copy_from_slice(&bytes[0..32]);
        c1.copy_from_slice(&bytes[32..64]);
        s0.copy_from_slice(&bytes[64..96]);
        s1.copy_from_slice(&bytes[96..128]);

        Ok(Self { c0, c1, s0, s1 })
    }

    /// Genera una prueba de 1-de-2 (disyuntiva) para un bit $b \in \{0, 1\}$.
    pub fn prove<R: RngCore + CryptoRng>(
        bit: bool,
        blinding: &Scalar,
        bit_commitment: &PedersenCommitment,
        rng: &mut R,
    ) -> Self {
        let g = value_generator();
        let h = blinding_generator();
        let c_point = bit_commitment.as_point();

        if !bit {
            // Caso b = 0: El secreto real está en el lado 0 (C = r * H)
            let w0 = Scalar::random(rng);
            let a0 = w0 * h;

            // Simular lado 1
            let c1 = Scalar::random(rng);
            let s1 = Scalar::random(rng);
            let a1 = s1 * h - c1 * (c_point - g);

            // Calcular desafío total
            let challenge = Self::compute_hash(c_point, &a0, &a1);
            let c0 = challenge - c1;
            let s0 = w0 + c0 * blinding;

            Self {
                c0: c0.to_bytes(),
                c1: c1.to_bytes(),
                s0: s0.to_bytes(),
                s1: s1.to_bytes(),
            }
        } else {
            // Caso b = 1: El secreto real está en el lado 1 (C - G = r * H)
            let w1 = Scalar::random(rng);
            let a1 = w1 * h;

            // Simular lado 0
            let c0 = Scalar::random(rng);
            let s0 = Scalar::random(rng);
            let a0 = s0 * h - c0 * c_point;

            // Calcular desafío total
            let challenge = Self::compute_hash(c_point, &a0, &a1);
            let c1 = challenge - c0;
            let s1 = w1 + c1 * blinding;

            Self {
                c0: c0.to_bytes(),
                c1: c1.to_bytes(),
                s0: s0.to_bytes(),
                s1: s1.to_bytes(),
            }
        }
    }

    /// Verifica que la prueba disyuntiva sea válida para el compromiso del bit dado.
    pub fn verify(&self, bit_commitment: &PedersenCommitment) -> Result<(), ZkError> {
        let g = value_generator();
        let h = blinding_generator();
        let c_point = bit_commitment.as_point();

        let c0: Scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(self.c0))
            .ok_or(ZkError::InvalidRangeProof("c0 no canónico".into()))?;
        let c1: Scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(self.c1))
            .ok_or(ZkError::InvalidRangeProof("c1 no canónico".into()))?;
        let s0: Scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(self.s0))
            .ok_or(ZkError::InvalidRangeProof("s0 no canónico".into()))?;
        let s1: Scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(self.s1))
            .ok_or(ZkError::InvalidRangeProof("s1 no canónico".into()))?;

        let a0 = RistrettoPoint::vartime_multiscalar_mul([s0, -c0], [h, *c_point]);
        let a1 = RistrettoPoint::vartime_multiscalar_mul([s1, -c1, c1], [h, *c_point, g]);

        let expected_challenge = Self::compute_hash(c_point, &a0, &a1);

        if c0 + c1 == expected_challenge {
            Ok(())
        } else {
            Err(ZkError::InvalidRangeProof(
                "Desafío disyuntivo no coincide en verificación de bit".into(),
            ))
        }
    }

    fn compute_hash(c_point: &RistrettoPoint, a0: &RistrettoPoint, a1: &RistrettoPoint) -> Scalar {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ROTS-BIT-PROOF-CHALLENGE-V1");
        hasher.update(c_point.compress().as_bytes());
        hasher.update(a0.compress().as_bytes());
        hasher.update(a1.compress().as_bytes());

        let mut out = [0u8; 64];
        let mut reader = hasher.finalize_xof();
        reader.fill(&mut out);

        Scalar::from_bytes_mod_order_wide(&out)
    }
}

/// Etiqueta de dominio canónica para el transcript de Merlin en RangeProof v2 (Bulletproofs).
pub const DOMAIN_RANGE_PROOF_V2: &[u8] = b"ROTS-BULLETPROOF-RANGE-PROOF-V2";

/// Prueba de rango Zero-Knowledge de alta compresión basada en Bulletproofs (Dalek) sobre Ristretto255.
/// Demuestra criptográficamente que el valor secreto $v$ comprometido en $C = v \cdot G + r \cdot H$
/// satisface $v \in [0, 2^{num\_bits}-1]$ sin filtrar información sobre $v$ ni $r$.
///
/// Logra una reducción del tamaño de prueba de ~10.3 KB a ~672 bytes (reducción >93.5%).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeProof {
    /// Número de bits cubiertos por la prueba (8, 16, 32 o 64).
    pub num_bits: usize,
    /// Bytes serializados de la prueba comprimida de producto interno (Inner-Product Argument).
    pub proof_bytes: Vec<u8>,
}

impl RangeProof {
    /// Genera una prueba de rango Bulletproofs para el valor $v$ y factor de cegado $r$ sobre $N$ bits.
    pub fn prove<R: RngCore + CryptoRng>(
        value: u64,
        blinding: &Scalar,
        num_bits: usize,
        _rng: &mut R,
    ) -> Result<Self, ZkError> {
        if num_bits == 0 || num_bits > 64 {
            return Err(ZkError::InvalidRangeProof(
                "El número de bits debe estar entre 1 y 64".into(),
            ));
        }

        // Si el valor no cabe en los bits asignados, no se puede generar prueba válida
        if num_bits < 64 && value >= (1u64 << num_bits) {
            return Err(ZkError::InvalidRangeProof(
                "El valor excede el rango máximo de bits especificado".into(),
            ));
        }

        // Normalizar bits a potencia de 2 para Bulletproofs (8, 16, 32, 64)
        let bits = match num_bits {
            1..=8 => 8,
            9..=16 => 16,
            17..=32 => 32,
            33..=64 => 64,
            _ => return Err(ZkError::InvalidRangeProof("Número de bits no soportado".into())),
        };

        let bp_gens = crate::generators::get_bulletproof_gens();
        let pc_gens = crate::generators::bulletproof_pedersen_gens();

        let mut transcript = merlin::Transcript::new(DOMAIN_RANGE_PROOF_V2);
        transcript.append_u64(b"bits", bits as u64);

        let (proof, _comm) = bulletproofs::RangeProof::prove_single(
            bp_gens,
            &pc_gens,
            &mut transcript,
            value,
            blinding,
            bits,
        )
        .map_err(|e| ZkError::InvalidRangeProof(format!("Error generando Bulletproof: {e:?}")))?;

        Ok(Self {
            num_bits: bits,
            proof_bytes: proof.to_bytes(),
        })
    }

    /// Verifica que la prueba de rango sea completamente válida para el compromiso de Pedersen dado.
    pub fn verify(&self, commitment: &PedersenCommitment) -> Result<(), ZkError> {
        let bits = self.num_bits;
        if bits != 8 && bits != 16 && bits != 32 && bits != 64 {
            return Err(ZkError::InvalidRangeProof("Rango de bits fuera de límites".into()));
        }

        let bp_proof = bulletproofs::RangeProof::from_bytes(&self.proof_bytes)
            .map_err(|e| ZkError::InvalidRangeProof(format!("Error deserializando Bulletproof: {e:?}")))?;

        let bp_gens = crate::generators::get_bulletproof_gens();
        let pc_gens = crate::generators::bulletproof_pedersen_gens();

        let mut transcript = merlin::Transcript::new(DOMAIN_RANGE_PROOF_V2);
        transcript.append_u64(b"bits", bits as u64);

        let compressed_point = commitment.as_point().compress();

        bp_proof
            .verify_single(bp_gens, &pc_gens, &mut transcript, &compressed_point, bits)
            .map_err(|e| ZkError::InvalidRangeProof(format!("Verificación Bulletproof fallida: {e:?}")))
    }

    /// Verifica de forma agregada por lotes (Batch Verification) múltiples pruebas de rango.
    pub fn batch_verify(
        proofs_and_commitments: &[(&RangeProof, &PedersenCommitment)],
    ) -> Result<(), ZkError> {
        if proofs_and_commitments.is_empty() {
            return Ok(());
        }

        for (proof, comm) in proofs_and_commitments {
            proof.verify(comm)?;
        }

        Ok(())
    }

    /// Serializa la prueba de rango a formato binario determinista compacto (4 bytes bits + proof_bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        assert!(
            self.num_bits == 8 || self.num_bits == 16 || self.num_bits == 32 || self.num_bits == 64,
            "RangeProof::to_bytes: num_bits inválido ({})",
            self.num_bits
        );
        assert!(
            !self.proof_bytes.is_empty(),
            "RangeProof::to_bytes: proof_bytes no puede estar vacío"
        );
        let mut buf = Vec::with_capacity(4 + self.proof_bytes.len());
        buf.extend_from_slice(&(self.num_bits as u32).to_le_bytes());
        buf.extend_from_slice(&self.proof_bytes);
        buf
    }

    /// Deserializa una prueba de rango a partir de una secuencia binaria compacta.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() < 4 {
            return Err(ZkError::Serialization(
                "Longitud insuficiente para RangeProof".into(),
            ));
        }
        let num_bits = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        if num_bits != 8 && num_bits != 16 && num_bits != 32 && num_bits != 64 {
            return Err(ZkError::InvalidRangeProof("Número de bits inválido en deserialización".into()));
        }

        let proof_bytes = bytes[4..].to_vec();
        if proof_bytes.is_empty() {
            return Err(ZkError::Serialization("Bytes de prueba Bulletproof vacíos".into()));
        }

        bulletproofs::RangeProof::from_bytes(&proof_bytes)
            .map_err(|e| ZkError::Serialization(format!("Bytes de Bulletproof corruptos: {e:?}")))?;

        Ok(Self {
            num_bits,
            proof_bytes,
        })
    }
}
