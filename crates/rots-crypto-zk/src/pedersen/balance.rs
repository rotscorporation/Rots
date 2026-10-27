//! Verificación homomórfica de balance y firma Schnorr de exceso de cegado.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use rand_core::{CryptoRng, RngCore};

use super::commitment::PedersenCommitment;
use crate::error::ZkError;
use crate::generators::blinding_generator;

/// Etiqueta de dominio para el desafío de la firma de exceso Schnorr.
pub const DOMAIN_EXCESS_SIGNATURE: &[u8] = b"ROTS-EXCESS-SCHNORR-V1";

/// Firma de exceso Schnorr que demuestra el conocimiento de $\Delta r = \sum r_{in} - \sum r_{out}$
/// sobre el generador $H$, certificando que la transacción conserva exactamente el valor sin crear dinero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcessSignature {
    /// Punto de anuncio $R_s = k \cdot H$ comprimido (32 bytes).
    pub r_point: [u8; 32],
    /// Escalar de respuesta $s = k + e \cdot \Delta r$ en bytes canónicos (32 bytes).
    pub s_scalar: [u8; 32],
}

impl ExcessSignature {
    /// Genera la firma de exceso utilizando la diferencia neta de factores de cegado $\Delta r$ y el sighash.
    pub fn sign<R: RngCore + CryptoRng>(
        excess_blinding: &Scalar,
        sighash: &[u8],
        rng: &mut R,
    ) -> Self {
        let h = blinding_generator();
        let k = Scalar::random(rng);
        let r_point = k * h;
        let r_bytes = r_point.compress().to_bytes();

        let public_excess_point = excess_blinding * h;

        let challenge = Self::compute_challenge(&public_excess_point, &r_point, sighash);
        let s = k + challenge * excess_blinding;

        Self {
            r_point: r_bytes,
            s_scalar: s.to_bytes(),
        }
    }

    /// Verifica que la firma sea válida para el punto de compromiso de exceso dado y el sighash.
    pub fn verify(
        &self,
        excess_commitment: &PedersenCommitment,
        sighash: &[u8],
    ) -> Result<(), ZkError> {
        let h = blinding_generator();

        let compressed_r = CompressedRistretto(self.r_point);
        let r_point = compressed_r
            .decompress()
            .ok_or(ZkError::InvalidCurvePoint)?;

        let s_scalar: Scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(self.s_scalar))
            .ok_or(ZkError::InvalidExcessSignature)?;

        let public_excess_point = excess_commitment.as_point();

        let challenge = Self::compute_challenge(public_excess_point, &r_point, sighash);

        let lhs = s_scalar * h;
        let rhs = r_point + challenge * public_excess_point;

        if lhs == rhs {
            Ok(())
        } else {
            Err(ZkError::InvalidExcessSignature)
        }
    }

    /// Verifica de forma agregada por lotes (batch verification) múltiples firmas de exceso
    /// en una sola operación multiescalar Pippenger, reduciendo drásticamente el costo de CPU.
    pub fn verify_batch(
        signatures: &[ExcessSignature],
        excess_commitments: &[PedersenCommitment],
        sighashes: &[&[u8]],
    ) -> Result<(), ZkError> {
        let n = signatures.len();
        if n != excess_commitments.len() || n != sighashes.len() {
            return Err(ZkError::Serialization(
                "Inconsistencia en la cantidad de firmas, compromisos o sighashes para verificación por lote".into(),
            ));
        }
        if n == 0 {
            return Ok(());
        }
        if n == 1 {
            return signatures[0].verify(&excess_commitments[0], sighashes[0]);
        }

        let h = blinding_generator();

        // Extraer coeficientes deterministas Fiat-Shamir usando BLAKE3 XOF para batching seguro
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ROTS-EXCESS-SIG-BATCH-COEFFS-V1");
        for ((sig, comm), sighash) in signatures.iter().zip(excess_commitments.iter()).zip(sighashes.iter()) {
            hasher.update(&sig.r_point);
            hasher.update(&sig.s_scalar);
            hasher.update(comm.as_point().compress().as_bytes());
            hasher.update(sighash);
        }
        let mut reader = hasher.finalize_xof();

        let mut h_scalar_sum = Scalar::ZERO;
        let mut points = Vec::with_capacity(2 * n + 1);
        let mut scalars = Vec::with_capacity(2 * n + 1);

        for i in 0..n {
            let sig = &signatures[i];
            let comm = &excess_commitments[i];
            let sighash = sighashes[i];

            let compressed_r = CompressedRistretto(sig.r_point);
            let r_point = compressed_r
                .decompress()
                .ok_or(ZkError::InvalidCurvePoint)?;

            let s_scalar: Scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(sig.s_scalar))
                .ok_or(ZkError::InvalidExcessSignature)?;

            let public_excess_point = comm.as_point();
            let challenge = Self::compute_challenge(public_excess_point, &r_point, sighash);

            // Coeficiente pseudoaleatorio de Schwartz-Zippel de 128/256 bits
            let mut z_buf = [0u8; 64];
            reader.fill(&mut z_buf);
            let z_i = Scalar::from_bytes_mod_order_wide(&z_buf);

            // sum_i z_i * (s_i * H - R_i - c_i * P_i) == 0
            h_scalar_sum += z_i * s_scalar;

            scalars.push(-z_i);
            points.push(r_point);

            scalars.push(-(z_i * challenge));
            points.push(*public_excess_point);
        }

        scalars.push(h_scalar_sum);
        points.push(h);

        let res = RistrettoPoint::vartime_multiscalar_mul(scalars.into_iter(), points.into_iter());

        if res == RistrettoPoint::default() {
            Ok(())
        } else {
            Err(ZkError::InvalidExcessSignature)
        }
    }

    /// Deriva el desafío escalar utilizando BLAKE3 sobre el generador H, la clave pública, el anuncio y el sighash.
    fn compute_challenge(
        public_excess: &RistrettoPoint,
        r_point: &RistrettoPoint,
        sighash: &[u8],
    ) -> Scalar {
        let h = blinding_generator();
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_EXCESS_SIGNATURE);
        hasher.update(h.compress().as_bytes());
        hasher.update(public_excess.compress().as_bytes());
        hasher.update(r_point.compress().as_bytes());
        hasher.update(sighash);

        let mut out = [0u8; 64];
        let mut reader = hasher.finalize_xof();
        reader.fill(&mut out);

        Scalar::from_bytes_mod_order_wide(&out)
    }

    /// Serializa la firma a 64 bytes.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..32].copy_from_slice(&self.r_point);
        out[32..64].copy_from_slice(&self.s_scalar);
        out
    }

    /// Deserializa la firma a partir de 64 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() != 64 {
            return Err(ZkError::Serialization(
                "La firma de exceso debe tener exactamente 64 bytes".into(),
            ));
        }

        let mut r_point = [0u8; 32];
        r_point.copy_from_slice(&bytes[0..32]);

        let mut s_scalar = [0u8; 32];
        s_scalar.copy_from_slice(&bytes[32..64]);

        Ok(Self { r_point, s_scalar })
    }
}

/// Verifica que una transacción confidencial conserve estrictamente el balance monetario:
///
/// \[
/// \sum C_{in} - \sum C_{out} - \text{Fee} \cdot G = \Delta r \cdot H
/// \]
pub fn verify_transaction_balance<V: super::commitment::IntoAmount128>(
    input_commitments: &[PedersenCommitment],
    output_commitments: &[PedersenCommitment],
    fee_atomic: V,
    excess_signature: &ExcessSignature,
    sighash: &[u8],
) -> Result<(), ZkError> {
    let sum_inputs: PedersenCommitment = input_commitments.iter().copied().sum();
    let sum_outputs: PedersenCommitment = output_commitments.iter().copied().sum();
    let fee_commitment = PedersenCommitment::commit_public(fee_atomic);

    // C_diff = Sum(C_in) - Sum(C_out) - Fee*G
    let excess_commitment = sum_inputs - sum_outputs - fee_commitment;

    // Verificar que C_diff sea un compromiso puro sobre H verificado por la firma Schnorr
    excess_signature.verify(&excess_commitment, sighash)
}
