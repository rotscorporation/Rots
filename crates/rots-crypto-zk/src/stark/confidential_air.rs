//! Circuitos AIR unificados para transacciones confidenciales Zero-ECC en ROTS:
//!
//! 1. `RangeCommitmentAir`: prueba dentro del propio STARK que los 128 bits reconstruidos en
//!    4 limbs de 32 bits (respetando el límite `num_bits` solicitado) pasan por la permutación
//!    completa Poseidon2-Goldilocks ($t=12, R_F=8, R_P=22$) y coinciden exactamente en la
//!    frontera final con el `PedersenCommitment` público.
//!
//! 2. `ConfidentialTxAir`: prueba en un único STARK la apertura Poseidon2 + rango de 128 bits
//!    de TODOS los compromisos de entrada y salida, junto con la conservación exacta de balance
//!    en $\mathbb{Z}$ ($\sum v_{\text{in}} = \sum v_{\text{out}} + \text{fee}$) usando limbs de
//!    32 bits y *carries* acotados por bits booleanos, eliminando cualquier *wrap-around* mod $p$.

use rand_core::{CryptoRng, RngCore};

use crate::error::ZkError;
use crate::generators::Scalar;
use crate::pedersen::commitment::PedersenCommitment;
use crate::stark::air_deep::{prove_deep_air, verify_deep_air, DeepAirCircuit, DeepAirProof, DEEP_AIR_BLOWUP};
use crate::stark::fri_ext2::StarkTranscript;
use crate::stark::goldilocks::{
    batch_lagrange_at_ext2, evaluate_coset_base, interpolate_domain, GoldilocksExt2,
    GoldilocksField, GOLDILOCKS_MODULUS,
};
use crate::stark::poseidon2::{
    apply_external_matrix_base, apply_external_matrix_ext2, apply_internal_matrix_base,
    apply_internal_matrix_ext2, poseidon2_commit_initial_state, poseidon2_constants,
    poseidon2_leaf, poseidon2_merkle_node, poseidon2_nullifier, poseidon2_pubkey,
    poseidon2_trace_rows, scalar_to_field_limbs, u128_to_limbs32, POSEIDON2_DOMAIN_COMMIT,
    POSEIDON2_DOMAIN_LEAF, POSEIDON2_DOMAIN_MERKLE, POSEIDON2_DOMAIN_NULLIFIER,
    POSEIDON2_DOMAIN_PK, POSEIDON2_FULL_ROUNDS_HALF, POSEIDON2_PARTIAL_ROUNDS, POSEIDON2_WIDTH,
};

pub const DOMAIN_RANGE_COMMITMENT_AIR: &[u8] = b"ROTS-RANGE-POSEIDON2-DEEP-AIR-V1";
pub const DOMAIN_CONFIDENTIAL_TX_AIR: &[u8] = b"ROTS-CONFIDENTIAL-TX-DEEP-AIR-V1";
pub const DOMAIN_CONFIDENTIAL_SPEND_AIR: &[u8] = b"ROTS-CONFIDENTIAL-SPEND-DEEP-AIR-V1";

/// Filas por bloque de UTXO (32 filas de reconstrucción de bits + 32 filas de Poseidon2 = 64).
pub const UTXO_BLOCK_ROWS: usize = 64;

/// Número de segmentos del cociente $Q_0..Q_6$ para restricciones de grado $8N - 8$ (S-box $x^7$).
pub const POSEIDON2_QUOTIENT_SEGMENTS: usize = 7;

/// Límite máximo de UTXOs por lado en `ConfidentialTxAir` acorde a bloques de 4s (cierra DoS ZK-05).
pub const MAX_TX_SIDE_UTXOS: usize = 256;

/// Filas mínimas aleatorias de cegamiento por columna (> 2 * 80 + 2 = 162) para Zero-Knowledge (ZK-03/04).
const MIN_BLINDING_ROWS: usize = 192;

/// Muestrea un elemento uniforme en `GoldilocksField` para filas de blinding Zero-Knowledge.
fn random_field<R: RngCore + CryptoRng>(rng: &mut R) -> GoldilocksField {
    loop {
        let v = rng.next_u64();
        if v < GOLDILOCKS_MODULUS {
            return GoldilocksField(v);
        }
    }
}

/// Evalúa un polinomio selector/constante definido por valores dispersos `(fila, valor)` en $H$
/// sobre el coset LDE $g \cdot D$ (tamaño `trace_len * DEEP_AIR_BLOWUP`).
fn sparse_poly_on_coset(
    trace_len: usize,
    entries: &[(usize, GoldilocksField)],
    coset_shift: GoldilocksField,
) -> Vec<GoldilocksField> {
    let mut evals = vec![GoldilocksField::ZERO; trace_len];
    for &(row, val) in entries {
        evals[row] = evals[row] + val;
    }
    let coeffs = interpolate_domain(&evals);
    evaluate_coset_base(&coeffs, trace_len * DEEP_AIR_BLOWUP, coset_shift)
}

/// Precalcula los selectores de Lagrange `L_0(z)..L_{limit-1}(z)` en $\mathbb{F}_{p^2}$
/// usando inversión por lotes de Montgomery (1 sola inversión total en lugar de `limit`, cierra ZK-05).
fn precompute_lagrange_table(
    z: GoldilocksExt2,
    z_h_at_z: GoldilocksExt2,
    trace_len: usize,
    limit: usize,
) -> Vec<GoldilocksExt2> {
    batch_lagrange_at_ext2(z, z_h_at_z, trace_len, limit)
        .expect("Punto OOD z pertenece a H (imposible tras challenge_ood_point)")
}

/// Evaluador rápido sobre tabla de Lagrange precalculada.
#[inline]
fn sparse_from_lagrange(
    lagrange: &[GoldilocksExt2],
    entries: &[(usize, GoldilocksField)],
) -> GoldilocksExt2 {
    let mut acc = GoldilocksExt2::ZERO;
    for &(row, val) in entries {
        if val != GoldilocksField::ZERO {
            acc = acc + lagrange[row].mul_base(val);
        }
    }
    acc
}

/// Construye las tablas dispersas de constantes de ronda Poseidon2 para un conjunto de bloques
/// que inician en las filas `block_bases`.
fn build_poseidon2_selectors(
    block_bases: &[usize],
) -> (
    Vec<(usize, GoldilocksField)>,          // sel_init_me (base + 32)
    Vec<(usize, GoldilocksField)>,          // sel_full (base + 33..37, base + 59..63)
    Vec<(usize, GoldilocksField)>,          // sel_partial (base + 37..59)
    [Vec<(usize, GoldilocksField)>; 12],    // rc_cols[0..12]
) {
    let rc = poseidon2_constants();
    let mut sel_init_me = Vec::with_capacity(block_bases.len());
    let mut sel_full = Vec::with_capacity(block_bases.len() * 8);
    let mut sel_partial = Vec::with_capacity(block_bases.len() * POSEIDON2_PARTIAL_ROUNDS);
    let mut rc_cols: [Vec<(usize, GoldilocksField)>; 12] = Default::default();

    for &base in block_bases {
        sel_init_me.push((base + 32, GoldilocksField::ONE));

        // 4 rondas completas iniciales en filas base + 33 .. base + 37
        for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
            let row = base + 33 + r;
            sel_full.push((row, GoldilocksField::ONE));
            for j in 0..POSEIDON2_WIDTH {
                rc_cols[j].push((row, rc.external_initial[r][j]));
            }
        }

        // 22 rondas parciales en filas base + 37 .. base + 59
        for r in 0..POSEIDON2_PARTIAL_ROUNDS {
            let row = base + 37 + r;
            sel_partial.push((row, GoldilocksField::ONE));
            rc_cols[0].push((row, rc.internal[r]));
        }

        // 4 rondas completas finales en filas base + 59 .. base + 63
        for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
            let row = base + 59 + r;
            sel_full.push((row, GoldilocksField::ONE));
            for j in 0..POSEIDON2_WIDTH {
                rc_cols[j].push((row, rc.external_terminal[r][j]));
            }
        }
    }

    (sel_init_me, sel_full, sel_partial, rc_cols)
}

// ============================================================================
// CIRCUITO 1: RangeCommitmentAir (Rango 8..128 bits + Apertura Poseidon2)
// ============================================================================

/// Circuito AIR unificado para `RangeProof`: prueba simultáneamente en el mismo STARK que
/// `value` tiene descomposición binaria válida de `num_bits` bits (en 4 limbs de 32 bits) y
/// que esos 4 limbs reconstruidos abren exactamente el `PedersenCommitment` Poseidon2 público.
#[derive(Clone, Debug)]
pub struct RangeCommitmentAir {
    pub num_bits: usize,
    pub commitment: PedersenCommitment,
}

impl RangeCommitmentAir {
    pub const NUM_COLS: usize = 20; // b[0..4], acc[0..4], s[0..12]
    pub const TRACE_LEN: usize = 256; // 64 activas + 192 de blinding ZK

    pub fn new(num_bits: usize, commitment: PedersenCommitment) -> Self {
        Self {
            num_bits,
            commitment,
        }
    }

    /// Construye la tabla de traza `20 × 256` (incluyendo 192 filas aleatorias de blinding ZK).
    pub fn build_trace<R: RngCore + CryptoRng>(
        &self,
        value: u128,
        blinding: &Scalar,
        rng: &mut R,
    ) -> Result<Vec<Vec<GoldilocksField>>, ZkError> {
        if self.num_bits < 128 && value >= (1u128 << self.num_bits) {
            return Err(ZkError::InvalidRangeProof(
                "El valor excede el rango num_bits especificado".into(),
            ));
        }

        let mut cols = vec![vec![GoldilocksField::ZERO; Self::TRACE_LEN]; Self::NUM_COLS];

        // 1. Filas 0..=32: descomposición binaria en 4 limbs de 32 bits (MSB a LSB) y acumuladores
        let limbs = u128_to_limbs32(value);
        for k in 0..4 {
            let limb_u32 = limbs[k].as_u64() as u32;
            let mut acc = GoldilocksField::ZERO;
            cols[4 + k][0] = acc;
            for i in 0..32 {
                let bit = ((limb_u32 >> (31 - i)) & 1) as u64;
                let bf = GoldilocksField(bit);
                cols[k][i] = bf;
                acc = acc + acc + bf;
                cols[4 + k][i + 1] = acc;
            }
            debug_assert_eq!(cols[4 + k][32], limbs[k]);
        }

        // 2. Filas 32..=63: permutación Poseidon2 completa tomando los 4 limbs reconstruidos + blinding
        let init_state = poseidon2_commit_initial_state(limbs, scalar_to_field_limbs(blinding));
        let p2_rows = poseidon2_trace_rows(init_state);
        for (offset, row) in p2_rows.iter().enumerate() {
            for j in 0..POSEIDON2_WIDTH {
                cols[8 + j][32 + offset] = row[j];
            }
        }

        // Verificar consistencia con el compromiso objetivo antes de generar la prueba
        for k in 0..4 {
            if cols[8 + k][63] != self.commitment.limbs[k] {
                return Err(ZkError::InvalidRangeProof(
                    "Los bits reconstruidos no abren al PedersenCommitment proporcionado".into(),
                ));
            }
        }

        // 3. Filas 64..256 (192 filas): relleno aleatorio criptográfico (Zero-Knowledge blinding)
        for col in &mut cols {
            for row in 64..Self::TRACE_LEN {
                col[row] = random_field(rng);
            }
        }

        Ok(cols)
    }

    fn build_zero_bit_selectors(&self) -> [Vec<(usize, GoldilocksField)>; 4] {
        let mut sel: [Vec<(usize, GoldilocksField)>; 4] = Default::default();
        for k in 0..4 {
            for i in 0..32 {
                let bit_pos = k * 32 + (31 - i);
                if bit_pos >= self.num_bits {
                    sel[k].push((i, GoldilocksField::ONE));
                }
            }
        }
        sel
    }
}

impl DeepAirCircuit for RangeCommitmentAir {
    fn domain_tag(&self) -> &'static [u8] {
        DOMAIN_RANGE_COMMITMENT_AIR
    }

    fn num_cols(&self) -> usize {
        Self::NUM_COLS
    }

    fn trace_len(&self) -> usize {
        Self::TRACE_LEN
    }

    fn num_quotient_segments(&self) -> usize {
        POSEIDON2_QUOTIENT_SEGMENTS
    }

    fn absorb_public_inputs(&self, transcript: &mut StarkTranscript) {
        transcript.absorb_u64(b"range_num_bits", self.num_bits as u64);
        for &limb in &self.commitment.limbs {
            transcript.absorb_field(b"range_commitment_limb", limb);
        }
    }

    fn eval_constraints_on_coset(
        &self,
        trace_lde: &[Vec<GoldilocksField>],
        alpha: GoldilocksExt2,
        coset_shift: GoldilocksField,
    ) -> Vec<GoldilocksExt2> {
        let n = Self::TRACE_LEN;
        let lde_len = n * DEEP_AIR_BLOWUP;

        let bits_entries: Vec<(usize, GoldilocksField)> =
            (0..32).map(|r| (r, GoldilocksField::ONE)).collect();
        let sel_bits = sparse_poly_on_coset(n, &bits_entries, coset_shift);
        let zero_bit_entries = self.build_zero_bit_selectors();
        let sel_zero_bits: [Vec<GoldilocksField>; 4] =
            core::array::from_fn(|k| sparse_poly_on_coset(n, &zero_bit_entries[k], coset_shift));

        let l0 = sparse_poly_on_coset(n, &[(0, GoldilocksField::ONE)], coset_shift);
        let l32 = sparse_poly_on_coset(n, &[(32, GoldilocksField::ONE)], coset_shift);
        let l63 = sparse_poly_on_coset(n, &[(63, GoldilocksField::ONE)], coset_shift);

        let (_sel_init_me, sel_full_e, sel_partial_e, rc_e) = build_poseidon2_selectors(&[0]);
        let sel_full = sparse_poly_on_coset(n, &sel_full_e, coset_shift);
        let sel_partial = sparse_poly_on_coset(n, &sel_partial_e, coset_shift);
        let rc_lde: [Vec<GoldilocksField>; 12] =
            core::array::from_fn(|j| sparse_poly_on_coset(n, &rc_e[j], coset_shift));

        // Precomputar potencias de alpha para las 64 restricciones
        let mut ap = Vec::with_capacity(64);
        let mut acc_a = GoldilocksExt2::ONE;
        for _ in 0..64 {
            ap.push(acc_a);
            acc_a = acc_a * alpha;
        }

        let mut out = Vec::with_capacity(lde_len);
        for i in 0..lde_len {
            let next_i = (i + DEEP_AIR_BLOWUP) % lde_len;
            let mut sum = GoldilocksExt2::ZERO;
            let mut idx = 0usize;

            let sb = sel_bits[i];
            let f0 = l0[i];
            let f32 = l32[i];
            let f63 = l63[i];
            let sf = sel_full[i];
            let sp = sel_partial[i];

            // 1. Booleanidad de bits b[0..4] (4 restricciones)
            for k in 0..4 {
                let b = trace_lde[k][i];
                let c = sb * b * (b - GoldilocksField::ONE);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 2. Bits superiores forzados a 0 según num_bits (4 restricciones)
            for k in 0..4 {
                let c = sel_zero_bits[k][i] * trace_lde[k][i];
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 3. Inicialización acc[0..4] == 0 en fila 0 (4 restricciones)
            for k in 0..4 {
                let c = f0 * trace_lde[4 + k][i];
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 4. Transición acc_next = 2 * acc + b en filas 0..32 (4 restricciones)
            for k in 0..4 {
                let a = trace_lde[4 + k][i];
                let a_next = trace_lde[4 + k][next_i];
                let b = trace_lde[k][i];
                let c = sb * (a_next - a - a - b);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 5. Enlace algebraico s[0..4] == acc[0..4] en fila 32 (4 restricciones)
            for k in 0..4 {
                let c = f32 * (trace_lde[8 + k][i] - trace_lde[4 + k][i]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 6. Constantes de dominio Poseidon2 en s[8..12] en fila 32 (4 restricciones)
            for k in 0..4 {
                let c = f32 * (trace_lde[16 + k][i] - POSEIDON2_DOMAIN_COMMIT[k]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            let mut s_curr = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
            let mut s_next = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
            for j in 0..POSEIDON2_WIDTH {
                s_curr[j] = trace_lde[8 + j][i];
                s_next[j] = trace_lde[8 + j][next_i];
            }

            // 7. Capa lineal inicial M_E en fila 32 -> 33 (12 restricciones)
            let mut me_init = s_curr;
            apply_external_matrix_base(&mut me_init);
            for j in 0..POSEIDON2_WIDTH {
                let c = f32 * (s_next[j] - me_init[j]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 8. 8 rondas completas Poseidon2: s_next = M_E((s + rc)^7) (12 restricciones)
            let mut full_state = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
            for j in 0..POSEIDON2_WIDTH {
                full_state[j] = (s_curr[j] + rc_lde[j][i]).pow7();
            }
            apply_external_matrix_base(&mut full_state);
            for j in 0..POSEIDON2_WIDTH {
                let c = sf * (s_next[j] - full_state[j]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 9. 22 rondas parciales Poseidon2: s0' = (s0 + rc0)^7, s_next = M_I(s') (12 restricciones)
            let mut part_state = s_curr;
            part_state[0] = (s_curr[0] + rc_lde[0][i]).pow7();
            apply_internal_matrix_base(&mut part_state);
            for j in 0..POSEIDON2_WIDTH {
                let c = sp * (s_next[j] - part_state[j]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 10. Frontera de compromiso en fila 63: s[0..4] == commitment.limbs[0..4] (4 restricciones)
            for k in 0..4 {
                let c = f63 * (s_curr[k] - self.commitment.limbs[k]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            debug_assert_eq!(idx, 64);
            out.push(sum);
        }
        out
    }

    fn eval_constraints_at_ood(
        &self,
        z: GoldilocksExt2,
        curr: &[GoldilocksExt2],
        next: &[GoldilocksExt2],
        alpha: GoldilocksExt2,
    ) -> GoldilocksExt2 {
        let n = Self::TRACE_LEN;
        let z_h_at_z = z.pow(n as u64) - GoldilocksExt2::ONE;
        let lag = precompute_lagrange_table(z, z_h_at_z, n, 64);

        let mut sb = GoldilocksExt2::ZERO;
        for r in 0..32 {
            sb = sb + lag[r];
        }
        let zero_bit_entries = self.build_zero_bit_selectors();
        let sel_zero_bits: [GoldilocksExt2; 4] =
            core::array::from_fn(|k| sparse_from_lagrange(&lag, &zero_bit_entries[k]));

        let f0 = lag[0];
        let f32 = lag[32];
        let f63 = lag[63];

        let (_sel_init_me, sel_full_e, sel_partial_e, rc_e) = build_poseidon2_selectors(&[0]);
        let sf = sparse_from_lagrange(&lag, &sel_full_e);
        let sp = sparse_from_lagrange(&lag, &sel_partial_e);
        let rc_z: [GoldilocksExt2; 12] =
            core::array::from_fn(|j| sparse_from_lagrange(&lag, &rc_e[j]));

        let mut ap = Vec::with_capacity(64);
        let mut acc_a = GoldilocksExt2::ONE;
        for _ in 0..64 {
            ap.push(acc_a);
            acc_a = acc_a * alpha;
        }

        let mut sum = GoldilocksExt2::ZERO;
        let mut idx = 0usize;

        // 1. Booleanidad
        for k in 0..4 {
            let b = curr[k];
            let c = sb * b * (b - GoldilocksExt2::ONE);
            sum = sum + ap[idx] * c;
            idx += 1;
        }
        // 2. Bits superiores en 0
        for k in 0..4 {
            let c = sel_zero_bits[k] * curr[k];
            sum = sum + ap[idx] * c;
            idx += 1;
        }
        // 3. acc[0..4] == 0 en fila 0
        for k in 0..4 {
            let c = f0 * curr[4 + k];
            sum = sum + ap[idx] * c;
            idx += 1;
        }
        // 4. Transición acc_next = 2*acc + b
        for k in 0..4 {
            let a = curr[4 + k];
            let a_next = next[4 + k];
            let b = curr[k];
            let c = sb * (a_next - a - a - b);
            sum = sum + ap[idx] * c;
            idx += 1;
        }
        // 5. Enlace s[0..4] == acc[0..4] en fila 32
        for k in 0..4 {
            let c = f32 * (curr[8 + k] - curr[4 + k]);
            sum = sum + ap[idx] * c;
            idx += 1;
        }
        // 6. Constantes de dominio Poseidon2 en fila 32
        for k in 0..4 {
            let c = f32 * (curr[16 + k] - GoldilocksExt2::from_base(POSEIDON2_DOMAIN_COMMIT[k]));
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        let mut s_curr = [GoldilocksExt2::ZERO; POSEIDON2_WIDTH];
        let mut s_next = [GoldilocksExt2::ZERO; POSEIDON2_WIDTH];
        for j in 0..POSEIDON2_WIDTH {
            s_curr[j] = curr[8 + j];
            s_next[j] = next[8 + j];
        }

        // 7. Capa lineal inicial M_E en fila 32 -> 33
        let mut me_init = s_curr;
        apply_external_matrix_ext2(&mut me_init);
        for j in 0..POSEIDON2_WIDTH {
            let c = f32 * (s_next[j] - me_init[j]);
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        // 8. 8 rondas completas
        let mut full_state = [GoldilocksExt2::ZERO; POSEIDON2_WIDTH];
        for j in 0..POSEIDON2_WIDTH {
            full_state[j] = (s_curr[j] + rc_z[j]).pow7();
        }
        apply_external_matrix_ext2(&mut full_state);
        for j in 0..POSEIDON2_WIDTH {
            let c = sf * (s_next[j] - full_state[j]);
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        // 9. 22 rondas parciales
        let mut part_state = s_curr;
        part_state[0] = (s_curr[0] + rc_z[0]).pow7();
        apply_internal_matrix_ext2(&mut part_state);
        for j in 0..POSEIDON2_WIDTH {
            let c = sp * (s_next[j] - part_state[j]);
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        // 10. Frontera de compromiso en fila 63
        for k in 0..4 {
            let c = f63 * (s_curr[k] - GoldilocksExt2::from_base(self.commitment.limbs[k]));
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        debug_assert_eq!(idx, 64);
        sum
    }
}

// ============================================================================
// CIRCUITO 2: ConfidentialTxAir (Apertura de todos los UTXOs + Balance exacto en Z)
// ============================================================================

/// Circuito AIR unificado para `ExcessSignature`: demuestra en una sola prueba STARK que:
/// 1. Todos los `input_commitments` y `output_commitments` abren vía Poseidon2 a montos válidos
///    en $[0, 2^{128}-1]$ descompuestos en 4 limbs de 32 bits.
/// 2. La suma entera exacta cumple $\sum v_{\text{in}} = \sum v_{\text{out}} + \text{fee}$
///    sin ningún *wrap-around* módulo $p = 2^{64} - 2^{32} + 1$.
/// 3. La prueba está vinculada criptográficamente al `message` (`sighash`) vía Fiat-Shamir.
#[derive(Clone, Debug)]
pub struct ConfidentialTxAir {
    pub input_commitments: Vec<PedersenCommitment>,
    pub output_commitments: Vec<PedersenCommitment>,
    pub explicit_fee: u128,
    pub message: Vec<u8>,
    trace_len: usize,
}

impl ConfidentialTxAir {
    pub const NUM_COLS: usize = 24; // b[0..4], acc[0..4], s[0..12], bal[0..4]
    const NUM_CONSTRAINTS: usize = 78;

    pub fn new(
        input_commitments: Vec<PedersenCommitment>,
        output_commitments: Vec<PedersenCommitment>,
        explicit_fee: u128,
        message: Vec<u8>,
    ) -> Result<Self, ZkError> {
        if input_commitments.len() > MAX_TX_SIDE_UTXOS
            || output_commitments.len() > MAX_TX_SIDE_UTXOS
        {
            return Err(ZkError::BalanceMismatch);
        }
        let total_utxos = input_commitments.len() + output_commitments.len();
        if total_utxos == 0 {
            return Err(ZkError::BalanceMismatch);
        }
        let active_rows = total_utxos * UTXO_BLOCK_ROWS + 34;
        let trace_len = (active_rows + MIN_BLINDING_ROWS)
            .next_power_of_two()
            .max(256);
        Ok(Self {
            input_commitments,
            output_commitments,
            explicit_fee,
            message,
            trace_len,
        })
    }

    #[inline]
    fn total_utxos(&self) -> usize {
        self.input_commitments.len() + self.output_commitments.len()
    }

    #[inline]
    fn carry_base(&self) -> usize {
        self.total_utxos() * UTXO_BLOCK_ROWS
    }

    #[inline]
    fn carry_end(&self) -> usize {
        self.carry_base() + 33
    }

    /// Construye la traza completa `24 × trace_len` de la transacción confidencial.
    pub fn build_trace<R: RngCore + CryptoRng>(
        &self,
        input_values: &[u128],
        input_blindings: &[Scalar],
        output_values: &[u128],
        output_blindings: &[Scalar],
        rng: &mut R,
    ) -> Result<Vec<Vec<GoldilocksField>>, ZkError> {
        if input_values.len() != self.input_commitments.len()
            || input_blindings.len() != self.input_commitments.len()
            || output_values.len() != self.output_commitments.len()
            || output_blindings.len() != self.output_commitments.len()
        {
            return Err(ZkError::BalanceMismatch);
        }

        // Comprobar conservación exacta en Z y calcular carries c0, c1, c2
        let mut sum_in_limbs = [0u128; 4];
        let mut sum_out_limbs = [0u128; 4];
        let fee_limbs_f = u128_to_limbs32(self.explicit_fee);
        for k in 0..4 {
            sum_out_limbs[k] = fee_limbs_f[k].as_u64() as u128;
        }
        for &v in input_values {
            let l = u128_to_limbs32(v);
            for k in 0..4 {
                sum_in_limbs[k] += l[k].as_u64() as u128;
            }
        }
        for &v in output_values {
            let l = u128_to_limbs32(v);
            for k in 0..4 {
                sum_out_limbs[k] += l[k].as_u64() as u128;
            }
        }

        let mut carries = [0i128; 3];
        let two32 = 1i128 << 32;
        let mut prev_carry = 0i128;
        for k in 0..3 {
            let diff = (sum_in_limbs[k] as i128) - (sum_out_limbs[k] as i128) + prev_carry;
            if diff % two32 != 0 {
                return Err(ZkError::BalanceMismatch);
            }
            let c = diff / two32;
            if c.abs() >= (1i128 << 16) {
                return Err(ZkError::BalanceMismatch);
            }
            carries[k] = c;
            prev_carry = c;
        }
        let diff3 = (sum_in_limbs[3] as i128) - (sum_out_limbs[3] as i128) + prev_carry;
        if diff3 != 0 {
            return Err(ZkError::BalanceMismatch);
        }

        let mut cols = vec![vec![GoldilocksField::ZERO; self.trace_len]; Self::NUM_COLS];

        // Inicializar bal[0..4] en -fee_limbs
        let mut cur_bal = [GoldilocksField::ZERO; 4];
        for k in 0..4 {
            cur_bal[k] = -fee_limbs_f[k];
        }

        // Llenar los bloques de 64 filas para entradas y salidas
        let n_in = self.input_commitments.len();
        let total = self.total_utxos();

        for u in 0..total {
            let base = u * UTXO_BLOCK_ROWS;
            let (val, blinding, expected_comm, is_input) = if u < n_in {
                (
                    input_values[u],
                    &input_blindings[u],
                    &self.input_commitments[u],
                    true,
                )
            } else {
                let oi = u - n_in;
                (
                    output_values[oi],
                    &output_blindings[oi],
                    &self.output_commitments[oi],
                    false,
                )
            };

            let limbs = u128_to_limbs32(val);

            // 1. Bits y acumuladores en base + 0 ..= base + 32
            for k in 0..4 {
                let limb_u32 = limbs[k].as_u64() as u32;
                let mut acc = GoldilocksField::ZERO;
                cols[4 + k][base] = acc;
                for i in 0..32 {
                    let bit = ((limb_u32 >> (31 - i)) & 1) as u64;
                    let bf = GoldilocksField(bit);
                    cols[k][base + i] = bf;
                    acc = acc + acc + bf;
                    cols[4 + k][base + i + 1] = acc;
                }
            }

            // 2. Permutación Poseidon2 en base + 32 ..= base + 63
            let init_state =
                poseidon2_commit_initial_state(limbs, scalar_to_field_limbs(blinding));
            let p2_rows = poseidon2_trace_rows(init_state);
            for (offset, row) in p2_rows.iter().enumerate() {
                for j in 0..POSEIDON2_WIDTH {
                    cols[8 + j][base + 32 + offset] = row[j];
                }
            }
            for k in 0..4 {
                if cols[8 + k][base + 63] != expected_comm.limbs[k] {
                    return Err(ZkError::BalanceMismatch);
                }
            }

            // 3. Columnas de balance bal[0..4] a lo largo del bloque
            for i in 0..=32 {
                for k in 0..4 {
                    cols[20 + k][base + i] = cur_bal[k];
                }
            }
            for k in 0..4 {
                if is_input {
                    cur_bal[k] = cur_bal[k] + limbs[k];
                } else {
                    cur_bal[k] = cur_bal[k] - limbs[k];
                }
            }
            for i in 33..UTXO_BLOCK_ROWS {
                for k in 0..4 {
                    cols[20 + k][base + i] = cur_bal[k];
                }
            }
        }

        // Bloque de carries: carry_base ..= carry_base + 33
        let cb = self.carry_base();
        let ce = self.carry_end();

        // Mantener bal[0..4] constante en todo el bloque de carries
        for row in cb..=ce {
            for k in 0..4 {
                cols[20 + k][row] = cur_bal[k];
            }
        }

        let mut c_pos = [0u32; 3];
        let mut c_neg = [0u32; 3];
        for k in 0..3 {
            if carries[k] >= 0 {
                c_pos[k] = carries[k] as u32;
            } else {
                c_neg[k] = (-carries[k]) as u32;
            }
        }

        // Sub-bloque 1 (16 bits): cb ..= cb + 16 reconstruye c_pos[0..3] en acc[0..3]
        for k in 0..3 {
            let mut acc = GoldilocksField::ZERO;
            cols[4 + k][cb] = acc;
            for i in 0..16 {
                let bit = ((c_pos[k] >> (15 - i)) & 1) as u64;
                let bf = GoldilocksField(bit);
                cols[k][cb + i] = bf;
                acc = acc + acc + bf;
                cols[4 + k][cb + i + 1] = acc;
            }
            // Copiar c_pos[k] a s[k] en cb + 16 y mantenerlo constante hasta ce = cb + 33
            for row in (cb + 16)..=ce {
                cols[8 + k][row] = acc;
            }
        }

        // Sub-bloque 2 (16 bits): cb + 17 ..= cb + 33 reconstruye c_neg[0..3] en acc[0..3]
        for k in 0..3 {
            let mut acc = GoldilocksField::ZERO;
            cols[4 + k][cb + 17] = acc;
            for i in 0..16 {
                let bit = ((c_neg[k] >> (15 - i)) & 1) as u64;
                let bf = GoldilocksField(bit);
                cols[k][cb + 17 + i] = bf;
                acc = acc + acc + bf;
                cols[4 + k][cb + 17 + i + 1] = acc;
            }
        }

        // Filas de blinding aleatorio Zero-Knowledge (ce + 1 .. trace_len)
        for col in &mut cols {
            for row in (ce + 1)..self.trace_len {
                col[row] = random_field(rng);
            }
        }

        Ok(cols)
    }

    /// Construye todos los selectores dispersos compartidos entre prover y verificador.
    #[allow(clippy::type_complexity)]
    fn build_all_selectors(
        &self,
    ) -> (
        Vec<(usize, GoldilocksField)>,          // sel_bits_32 (UTXOs)
        Vec<(usize, GoldilocksField)>,          // sel_bits_16 (carries)
        Vec<(usize, GoldilocksField)>,          // sel_acc_zero_all (base+0 de cada UTXO)
        Vec<(usize, GoldilocksField)>,          // sel_acc_zero_carry (cb y cb+17)
        Vec<(usize, GoldilocksField)>,          // sel_init_me (base+32)
        Vec<(usize, GoldilocksField)>,          // sel_full
        Vec<(usize, GoldilocksField)>,          // sel_partial
        [Vec<(usize, GoldilocksField)>; 12],    // rc_cols
        Vec<(usize, GoldilocksField)>,          // sel_comm_out (base+63)
        [Vec<(usize, GoldilocksField)>; 4],     // comm_target[0..4] (en base+63)
        Vec<(usize, GoldilocksField)>,          // sel_bal_add (base+32 de entradas)
        Vec<(usize, GoldilocksField)>,          // sel_bal_sub (base+32 de salidas)
        Vec<(usize, GoldilocksField)>,          // sel_bal_hold (todas las demás en 0..ce)
        Vec<(usize, GoldilocksField)>,          // sel_cpos_hold (cb+16 .. ce)
    ) {
        let total = self.total_utxos();
        let n_in = self.input_commitments.len();
        let cb = self.carry_base();
        let ce = self.carry_end();

        let block_bases: Vec<usize> = (0..total).map(|u| u * UTXO_BLOCK_ROWS).collect();
        let (sel_init_me, sel_full, sel_partial, rc_cols) =
            build_poseidon2_selectors(&block_bases);

        let mut sel_bits_32 = Vec::with_capacity(total * 32);
        let mut sel_acc_zero_all = Vec::with_capacity(total);
        let mut sel_comm_out = Vec::with_capacity(total);
        let mut comm_target: [Vec<(usize, GoldilocksField)>; 4] = Default::default();
        let mut sel_bal_add = Vec::with_capacity(n_in);
        let mut sel_bal_sub = Vec::with_capacity(self.output_commitments.len());

        for u in 0..total {
            let base = u * UTXO_BLOCK_ROWS;
            sel_acc_zero_all.push((base, GoldilocksField::ONE));
            for i in 0..32 {
                sel_bits_32.push((base + i, GoldilocksField::ONE));
            }
            let comm = if u < n_in {
                sel_bal_add.push((base + 32, GoldilocksField::ONE));
                &self.input_commitments[u]
            } else {
                sel_bal_sub.push((base + 32, GoldilocksField::ONE));
                &self.output_commitments[u - n_in]
            };
            sel_comm_out.push((base + 63, GoldilocksField::ONE));
            for k in 0..4 {
                comm_target[k].push((base + 63, comm.limbs[k]));
            }
        }

        let mut sel_bits_16 = Vec::with_capacity(32);
        for i in 0..16 {
            sel_bits_16.push((cb + i, GoldilocksField::ONE));
            sel_bits_16.push((cb + 17 + i, GoldilocksField::ONE));
        }
        let sel_acc_zero_carry = vec![
            (cb, GoldilocksField::ONE),
            (cb + 17, GoldilocksField::ONE),
        ];

        let mut sel_bal_hold = Vec::with_capacity(ce);
        for row in 0..ce {
            let is_update = row < cb && (row % UTXO_BLOCK_ROWS == 32);
            if !is_update {
                sel_bal_hold.push((row, GoldilocksField::ONE));
            }
        }

        let mut sel_cpos_hold = Vec::with_capacity(17);
        for row in (cb + 16)..ce {
            sel_cpos_hold.push((row, GoldilocksField::ONE));
        }

        (
            sel_bits_32,
            sel_bits_16,
            sel_acc_zero_all,
            sel_acc_zero_carry,
            sel_init_me,
            sel_full,
            sel_partial,
            rc_cols,
            sel_comm_out,
            comm_target,
            sel_bal_add,
            sel_bal_sub,
            sel_bal_hold,
            sel_cpos_hold,
        )
    }
}

impl DeepAirCircuit for ConfidentialTxAir {
    fn domain_tag(&self) -> &'static [u8] {
        DOMAIN_CONFIDENTIAL_TX_AIR
    }

    fn num_cols(&self) -> usize {
        Self::NUM_COLS
    }

    fn trace_len(&self) -> usize {
        self.trace_len
    }

    fn num_quotient_segments(&self) -> usize {
        POSEIDON2_QUOTIENT_SEGMENTS
    }

    fn absorb_public_inputs(&self, transcript: &mut StarkTranscript) {
        transcript.absorb_u64(b"tx_n_in", self.input_commitments.len() as u64);
        for c in &self.input_commitments {
            for &limb in &c.limbs {
                transcript.absorb_field(b"tx_in_comm", limb);
            }
        }
        transcript.absorb_u64(b"tx_n_out", self.output_commitments.len() as u64);
        for c in &self.output_commitments {
            for &limb in &c.limbs {
                transcript.absorb_field(b"tx_out_comm", limb);
            }
        }
        transcript.absorb_bytes(b"tx_explicit_fee", &self.explicit_fee.to_le_bytes());
        transcript.absorb_bytes(b"tx_message", &self.message);
    }

    fn eval_constraints_on_coset(
        &self,
        trace_lde: &[Vec<GoldilocksField>],
        alpha: GoldilocksExt2,
        coset_shift: GoldilocksField,
    ) -> Vec<GoldilocksExt2> {
        let n = self.trace_len;
        let lde_len = n * DEEP_AIR_BLOWUP;
        let cb = self.carry_base();
        let ce = self.carry_end();
        let fee_limbs = u128_to_limbs32(self.explicit_fee);
        let two32 = GoldilocksField(1u64 << 32);

        let (
            sel_bits_32_e,
            sel_bits_16_e,
            sel_acc_zero_all_e,
            sel_acc_zero_carry_e,
            sel_init_me_e,
            sel_full_e,
            sel_partial_e,
            rc_e,
            sel_comm_out_e,
            comm_target_e,
            sel_bal_add_e,
            sel_bal_sub_e,
            sel_bal_hold_e,
            sel_cpos_hold_e,
        ) = self.build_all_selectors();

        let sel_bits_32 = sparse_poly_on_coset(n, &sel_bits_32_e, coset_shift);
        let sel_bits_16 = sparse_poly_on_coset(n, &sel_bits_16_e, coset_shift);
        let sel_acc_zero_all = sparse_poly_on_coset(n, &sel_acc_zero_all_e, coset_shift);
        let sel_acc_zero_carry = sparse_poly_on_coset(n, &sel_acc_zero_carry_e, coset_shift);
        let sel_init_me = sparse_poly_on_coset(n, &sel_init_me_e, coset_shift);
        let sel_full = sparse_poly_on_coset(n, &sel_full_e, coset_shift);
        let sel_partial = sparse_poly_on_coset(n, &sel_partial_e, coset_shift);
        let rc_lde: [Vec<GoldilocksField>; 12] =
            core::array::from_fn(|j| sparse_poly_on_coset(n, &rc_e[j], coset_shift));
        let sel_comm_out = sparse_poly_on_coset(n, &sel_comm_out_e, coset_shift);
        let comm_target: [Vec<GoldilocksField>; 4] =
            core::array::from_fn(|k| sparse_poly_on_coset(n, &comm_target_e[k], coset_shift));
        let sel_bal_add = sparse_poly_on_coset(n, &sel_bal_add_e, coset_shift);
        let sel_bal_sub = sparse_poly_on_coset(n, &sel_bal_sub_e, coset_shift);
        let sel_bal_hold = sparse_poly_on_coset(n, &sel_bal_hold_e, coset_shift);
        let sel_cpos_hold = sparse_poly_on_coset(n, &sel_cpos_hold_e, coset_shift);

        let l0 = sparse_poly_on_coset(n, &[(0, GoldilocksField::ONE)], coset_shift);
        let l_cpos_save = sparse_poly_on_coset(n, &[(cb + 16, GoldilocksField::ONE)], coset_shift);
        let l_ce = sparse_poly_on_coset(n, &[(ce, GoldilocksField::ONE)], coset_shift);

        let mut ap = Vec::with_capacity(Self::NUM_CONSTRAINTS);
        let mut acc_a = GoldilocksExt2::ONE;
        for _ in 0..Self::NUM_CONSTRAINTS {
            ap.push(acc_a);
            acc_a = acc_a * alpha;
        }

        let mut out = Vec::with_capacity(lde_len);
        for i in 0..lde_len {
            let next_i = (i + DEEP_AIR_BLOWUP) % lde_len;
            let mut sum = GoldilocksExt2::ZERO;
            let mut idx = 0usize;

            let sb32 = sel_bits_32[i];
            let sb16 = sel_bits_16[i];
            let saz_all = sel_acc_zero_all[i];
            let saz_c = sel_acc_zero_carry[i];
            let f_init = sel_init_me[i];
            let sf = sel_full[i];
            let sp = sel_partial[i];
            let f_cout = sel_comm_out[i];
            let f_add = sel_bal_add[i];
            let f_sub = sel_bal_sub[i];
            let f_hold = sel_bal_hold[i];
            let f_cph = sel_cpos_hold[i];
            let f0 = l0[i];
            let f_cps = l_cpos_save[i];
            let f_ce = l_ce[i];

            // 1. Booleanidad de bits en UTXOs (cols 0..4) y carries (cols 0..3): 4 restricciones
            for k in 0..4 {
                let b = trace_lde[k][i];
                let sel_b = if k < 3 { sb32 + sb16 } else { sb32 };
                let c = sel_b * b * (b - GoldilocksField::ONE);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 2. Inicialización acc == 0 al inicio de cada bloque UTXO y cada sub-bloque de carry: 4 restricciones
            for k in 0..4 {
                let sel_z = if k < 3 { saz_all + saz_c } else { saz_all };
                let c = sel_z * trace_lde[4 + k][i];
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 3. Transición acc_next = 2*acc + b en UTXOs (cols 0..4) y carries (cols 0..3): 4 restricciones
            for k in 0..4 {
                let sel_t = if k < 3 { sb32 + sb16 } else { sb32 };
                let a = trace_lde[4 + k][i];
                let a_next = trace_lde[4 + k][next_i];
                let b = trace_lde[k][i];
                let c = sel_t * (a_next - a - a - b);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 4. Enlace s[0..4] == acc[0..4] en base+32 de cada UTXO: 4 restricciones
            for k in 0..4 {
                let c = f_init * (trace_lde[8 + k][i] - trace_lde[4 + k][i]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 5. Constantes de dominio Poseidon2 en s[8..12] en base+32: 4 restricciones
            for k in 0..4 {
                let c = f_init * (trace_lde[16 + k][i] - POSEIDON2_DOMAIN_COMMIT[k]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            let mut s_curr = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
            let mut s_next = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
            for j in 0..POSEIDON2_WIDTH {
                s_curr[j] = trace_lde[8 + j][i];
                s_next[j] = trace_lde[8 + j][next_i];
            }

            // 6. Capa lineal inicial M_E en base+32 -> base+33: 12 restricciones
            let mut me_init = s_curr;
            apply_external_matrix_base(&mut me_init);
            for j in 0..POSEIDON2_WIDTH {
                let c = f_init * (s_next[j] - me_init[j]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 7. 8 rondas completas Poseidon2 por UTXO: 12 restricciones
            let mut full_state = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
            for j in 0..POSEIDON2_WIDTH {
                full_state[j] = (s_curr[j] + rc_lde[j][i]).pow7();
            }
            apply_external_matrix_base(&mut full_state);
            for j in 0..POSEIDON2_WIDTH {
                let c = sf * (s_next[j] - full_state[j]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 8. 22 rondas parciales Poseidon2 por UTXO: 12 restricciones
            let mut part_state = s_curr;
            part_state[0] = (s_curr[0] + rc_lde[0][i]).pow7();
            apply_internal_matrix_base(&mut part_state);
            for j in 0..POSEIDON2_WIDTH {
                let c = sp * (s_next[j] - part_state[j]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 9. Frontera de compromiso en base+63 de cada UTXO: s[k] == comm_target[k]: 4 restricciones
            // (Nota: f_cout*s_curr[k] - comm_target[k] se anula en todas las filas fuera de base+63
            //  porque tanto f_cout como comm_target valen 0 fuera de base+63, y en base+63 vale s[k] - comm[k])
            for k in 0..4 {
                let c = f_cout * s_curr[k] - comm_target[k][i];
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 10. Inicialización de balance bal[k] == -fee_limbs[k] en fila 0: 4 restricciones
            for k in 0..4 {
                let c = f0 * (trace_lde[20 + k][i] + fee_limbs[k]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 11. Transición de balance bal[0..4] (hold / +acc en entradas / -acc en salidas): 4 restricciones
            for k in 0..4 {
                let bal = trace_lde[20 + k][i];
                let bal_next = trace_lde[20 + k][next_i];
                let a = trace_lde[4 + k][i];
                let c = f_hold * (bal_next - bal)
                    + f_add * (bal_next - bal - a)
                    + f_sub * (bal_next - bal + a);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 12. Guardar c_pos[0..3] en s[0..3] en cb+16: 3 restricciones
            for k in 0..3 {
                let c = f_cps * (s_curr[k] - trace_lde[4 + k][i]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 13. Mantener c_pos[0..3] en s[0..3] desde cb+16 hasta ce: 3 restricciones
            for k in 0..3 {
                let c = f_cph * (s_next[k] - s_curr[k]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 14. Conservación exacta de balance en Z en fila ce = carry_end: 4 restricciones
            let c0 = s_curr[0] - trace_lde[4][i];
            let c1 = s_curr[1] - trace_lde[5][i];
            let c2 = s_curr[2] - trace_lde[6][i];
            let bal0 = trace_lde[20][i];
            let bal1 = trace_lde[21][i];
            let bal2 = trace_lde[22][i];
            let bal3 = trace_lde[23][i];

            let eq0 = f_ce * (bal0 - c0 * two32);
            let eq1 = f_ce * (bal1 + c0 - c1 * two32);
            let eq2 = f_ce * (bal2 + c1 - c2 * two32);
            let eq3 = f_ce * (bal3 + c2);

            sum = sum + ap[idx].mul_base(eq0);
            idx += 1;
            sum = sum + ap[idx].mul_base(eq1);
            idx += 1;
            sum = sum + ap[idx].mul_base(eq2);
            idx += 1;
            sum = sum + ap[idx].mul_base(eq3);
            idx += 1;

            // (3 restricciones de relleno no usadas — verificamos conteo exacto)
            debug_assert_eq!(idx, 78);
            out.push(sum);
        }
        out
    }

    fn eval_constraints_at_ood(
        &self,
        z: GoldilocksExt2,
        curr: &[GoldilocksExt2],
        next: &[GoldilocksExt2],
        alpha: GoldilocksExt2,
    ) -> GoldilocksExt2 {
        let n = self.trace_len;
        let cb = self.carry_base();
        let ce = self.carry_end();
        let fee_limbs = u128_to_limbs32(self.explicit_fee);
        let two32 = GoldilocksField(1u64 << 32);

        let z_h_at_z = z.pow(n as u64) - GoldilocksExt2::ONE;
        let lag = precompute_lagrange_table(z, z_h_at_z, n, ce + 1);

        let (
            sel_bits_32_e,
            sel_bits_16_e,
            sel_acc_zero_all_e,
            sel_acc_zero_carry_e,
            sel_init_me_e,
            sel_full_e,
            sel_partial_e,
            rc_e,
            sel_comm_out_e,
            comm_target_e,
            sel_bal_add_e,
            sel_bal_sub_e,
            sel_bal_hold_e,
            sel_cpos_hold_e,
        ) = self.build_all_selectors();

        let sb32 = sparse_from_lagrange(&lag, &sel_bits_32_e);
        let sb16 = sparse_from_lagrange(&lag, &sel_bits_16_e);
        let saz_all = sparse_from_lagrange(&lag, &sel_acc_zero_all_e);
        let saz_c = sparse_from_lagrange(&lag, &sel_acc_zero_carry_e);
        let f_init = sparse_from_lagrange(&lag, &sel_init_me_e);
        let sf = sparse_from_lagrange(&lag, &sel_full_e);
        let sp = sparse_from_lagrange(&lag, &sel_partial_e);
        let rc_z: [GoldilocksExt2; 12] =
            core::array::from_fn(|j| sparse_from_lagrange(&lag, &rc_e[j]));
        let f_cout = sparse_from_lagrange(&lag, &sel_comm_out_e);
        let comm_target_z: [GoldilocksExt2; 4] =
            core::array::from_fn(|k| sparse_from_lagrange(&lag, &comm_target_e[k]));
        let f_add = sparse_from_lagrange(&lag, &sel_bal_add_e);
        let f_sub = sparse_from_lagrange(&lag, &sel_bal_sub_e);
        let f_hold = sparse_from_lagrange(&lag, &sel_bal_hold_e);
        let f_cph = sparse_from_lagrange(&lag, &sel_cpos_hold_e);

        let f0 = lag[0];
        let f_cps = lag[cb + 16];
        let f_ce = lag[ce];

        let mut ap = Vec::with_capacity(Self::NUM_CONSTRAINTS);
        let mut acc_a = GoldilocksExt2::ONE;
        for _ in 0..Self::NUM_CONSTRAINTS {
            ap.push(acc_a);
            acc_a = acc_a * alpha;
        }

        let mut sum = GoldilocksExt2::ZERO;
        let mut idx = 0usize;

        // 1. Booleanidad
        for k in 0..4 {
            let b = curr[k];
            let sel_b = if k < 3 { sb32 + sb16 } else { sb32 };
            let c = sel_b * b * (b - GoldilocksExt2::ONE);
            sum = sum + ap[idx] * c;
            idx += 1;
        }
        // 2. acc == 0 en inicio de bloques
        for k in 0..4 {
            let sel_z = if k < 3 { saz_all + saz_c } else { saz_all };
            let c = sel_z * curr[4 + k];
            sum = sum + ap[idx] * c;
            idx += 1;
        }
        // 3. acc_next = 2*acc + b
        for k in 0..4 {
            let sel_t = if k < 3 { sb32 + sb16 } else { sb32 };
            let a = curr[4 + k];
            let a_next = next[4 + k];
            let b = curr[k];
            let c = sel_t * (a_next - a - a - b);
            sum = sum + ap[idx] * c;
            idx += 1;
        }
        // 4. Enlace s[0..4] == acc[0..4]
        for k in 0..4 {
            let c = f_init * (curr[8 + k] - curr[4 + k]);
            sum = sum + ap[idx] * c;
            idx += 1;
        }
        // 5. Constantes de dominio Poseidon2
        for k in 0..4 {
            let c = f_init * (curr[16 + k] - GoldilocksExt2::from_base(POSEIDON2_DOMAIN_COMMIT[k]));
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        let mut s_curr = [GoldilocksExt2::ZERO; POSEIDON2_WIDTH];
        let mut s_next = [GoldilocksExt2::ZERO; POSEIDON2_WIDTH];
        for j in 0..POSEIDON2_WIDTH {
            s_curr[j] = curr[8 + j];
            s_next[j] = next[8 + j];
        }

        // 6. M_E inicial
        let mut me_init = s_curr;
        apply_external_matrix_ext2(&mut me_init);
        for j in 0..POSEIDON2_WIDTH {
            let c = f_init * (s_next[j] - me_init[j]);
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        // 7. 8 rondas completas
        let mut full_state = [GoldilocksExt2::ZERO; POSEIDON2_WIDTH];
        for j in 0..POSEIDON2_WIDTH {
            full_state[j] = (s_curr[j] + rc_z[j]).pow7();
        }
        apply_external_matrix_ext2(&mut full_state);
        for j in 0..POSEIDON2_WIDTH {
            let c = sf * (s_next[j] - full_state[j]);
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        // 8. 22 rondas parciales
        let mut part_state = s_curr;
        part_state[0] = (s_curr[0] + rc_z[0]).pow7();
        apply_internal_matrix_ext2(&mut part_state);
        for j in 0..POSEIDON2_WIDTH {
            let c = sp * (s_next[j] - part_state[j]);
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        // 9. Compromisos de salida Poseidon2 en base+63
        for k in 0..4 {
            let c = f_cout * s_curr[k] - comm_target_z[k];
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        // 10. Balance inicial bal[k] == -fee_limbs[k]
        for k in 0..4 {
            let c = f0 * (curr[20 + k] + GoldilocksExt2::from_base(fee_limbs[k]));
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        // 11. Transición de balance
        for k in 0..4 {
            let bal = curr[20 + k];
            let bal_next = next[20 + k];
            let a = curr[4 + k];
            let c = f_hold * (bal_next - bal)
                + f_add * (bal_next - bal - a)
                + f_sub * (bal_next - bal + a);
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        // 12. Guardar c_pos en s[0..3]
        for k in 0..3 {
            let c = f_cps * (s_curr[k] - curr[4 + k]);
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        // 13. Mantener c_pos constante
        for k in 0..3 {
            let c = f_cph * (s_next[k] - s_curr[k]);
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        // 14. Conservación exacta de balance en Z
        let c0 = s_curr[0] - curr[4];
        let c1 = s_curr[1] - curr[5];
        let c2 = s_curr[2] - curr[6];
        let bal0 = curr[20];
        let bal1 = curr[21];
        let bal2 = curr[22];
        let bal3 = curr[23];

        let eq0 = f_ce * (bal0 - c0.mul_base(two32));
        let eq1 = f_ce * (bal1 + c0 - c1.mul_base(two32));
        let eq2 = f_ce * (bal2 + c1 - c2.mul_base(two32));
        let eq3 = f_ce * (bal3 + c2);

        sum = sum + ap[idx] * eq0;
        idx += 1;
        sum = sum + ap[idx] * eq1;
        idx += 1;
        sum = sum + ap[idx] * eq2;
        idx += 1;
        sum = sum + ap[idx] * eq3;
        idx += 1;

        debug_assert_eq!(idx, 78);
        sum
    }
}

// ===========================================================================
// 3. ConfidentialSpendAir: Prueba ZK in-circuit de pertenencia Merkle Poseidon2,
//    derivación de clave pública y derivación de Nullifier (cierra ZK-01 / C-UTXO-01)
// ===========================================================================

/// Profundidad estándar del árbol Merkle Poseidon2 in-circuit (32 niveles).
pub const SPEND_MERKLE_DEPTH: usize = 32;
/// Filas por bloque Poseidon2 (1 init + 31 transiciones = 32 filas).
const POSEIDON2_STEP_ROWS: usize = 32;
/// Total de permutaciones Poseidon2 en `ConfidentialSpendAir`:
/// 1 (pk) + 1 (leaf) + 32 (Merkle) + 1 (nullifier) = 35 bloques = 1120 filas activas.
const SPEND_TOTAL_BLOCKS: usize = 3 + SPEND_MERKLE_DEPTH;
const SPEND_ACTIVE_ROWS: usize = SPEND_TOTAL_BLOCKS * POSEIDON2_STEP_ROWS; // 1120

/// Construye los selectores Poseidon2 para bloques consecutivos de 32 filas (sin filas de bits previas).
fn build_direct_poseidon2_selectors(
    block_bases: &[usize],
) -> (
    Vec<(usize, GoldilocksField)>,
    Vec<(usize, GoldilocksField)>,
    Vec<(usize, GoldilocksField)>,
    [Vec<(usize, GoldilocksField)>; 12],
) {
    let rc = poseidon2_constants();
    let mut sel_init_me = Vec::with_capacity(block_bases.len());
    let mut sel_full = Vec::with_capacity(block_bases.len() * 8);
    let mut sel_partial = Vec::with_capacity(block_bases.len() * POSEIDON2_PARTIAL_ROUNDS);
    let mut rc_cols: [Vec<(usize, GoldilocksField)>; 12] = Default::default();

    for &base in block_bases {
        sel_init_me.push((base, GoldilocksField::ONE));
        for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
            let row = base + 1 + r;
            sel_full.push((row, GoldilocksField::ONE));
            for j in 0..POSEIDON2_WIDTH {
                rc_cols[j].push((row, rc.external_initial[r][j]));
            }
        }
        for r in 0..POSEIDON2_PARTIAL_ROUNDS {
            let row = base + 5 + r;
            sel_partial.push((row, GoldilocksField::ONE));
            rc_cols[0].push((row, rc.internal[r]));
        }
        for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
            let row = base + 27 + r;
            sel_full.push((row, GoldilocksField::ONE));
            for j in 0..POSEIDON2_WIDTH {
                rc_cols[j].push((row, rc.external_terminal[r][j]));
            }
        }
    }
    (sel_init_me, sel_full, sel_partial, rc_cols)
}

/// Circuito STARK AIR de gasto anónimo post-cuántico (cierra ZK-01 / C-UTXO-01):
///
/// Prueba **dentro del STARK** (sin revelar `sk`, `pk`, ni `leaf_index` en claro) que:
/// 1. `pk = Poseidon2(sk || 0 || DOMAIN_PK)[0..4]`
/// 2. `leaf = Poseidon2(comm || pk || DOMAIN_LEAF)[0..4]`
/// 3. Existe un camino Merkle Poseidon2 de 32 niveles desde `leaf` hasta el `anchor_root` público
///    con bits de dirección booleanos secretos `dir_d * (dir_d - 1) = 0`.
/// 4. `nullifier = Poseidon2(sk || comm || DOMAIN_NULLIFIER)[0..4]` coincide en frontera con
///    el `nullifier` público de la transacción.
/// 5. Opcionalmente vincula `comm == expected_commitment` (para cerrar `pqc_commitment <-> commitment`).
#[derive(Clone, Debug)]
pub struct ConfidentialSpendAir {
    pub anchor_root: [GoldilocksField; 4],
    pub nullifier: [GoldilocksField; 4],
    pub bound_commitment: Option<[GoldilocksField; 4]>,
    pub sighash: Vec<u8>,
}

impl ConfidentialSpendAir {
    /// Columnas: `s[0..12]`, `sk[0..4]` (12..16), `comm[0..4]` (16..20), `dir` (20).
    pub const NUM_COLS: usize = 21;
    /// 1120 filas activas + 928 filas aleatorias de blinding ZK (>> 2 * 80 + 2 = 162).
    pub const TRACE_LEN: usize = 2048;
    const NUM_CONSTRAINTS: usize = 65;

    pub fn new(
        anchor_root: [GoldilocksField; 4],
        nullifier: [GoldilocksField; 4],
        bound_commitment: Option<[GoldilocksField; 4]>,
        sighash: Vec<u8>,
    ) -> Self {
        Self {
            anchor_root,
            nullifier,
            bound_commitment,
            sighash,
        }
    }

    /// Construye la traza `21 × 2048` del circuito de gasto anónimo verificando toda la cadena antes de probar.
    pub fn build_trace<R: RngCore + CryptoRng>(
        &self,
        sk_limbs: [GoldilocksField; 4],
        comm_limbs: [GoldilocksField; 4],
        merkle_siblings: &[[GoldilocksField; 4]; SPEND_MERKLE_DEPTH],
        leaf_index: u64,
        rng: &mut R,
    ) -> Result<Vec<Vec<GoldilocksField>>, ZkError> {
        if let Some(expected_c) = self.bound_commitment {
            if expected_c != comm_limbs {
                return Err(ZkError::InvalidRangeProof(
                    "comm_limbs no coincide con bound_commitment en ConfidentialSpendAir".into(),
                ));
            }
        }

        let mut cols = vec![vec![GoldilocksField::ZERO; Self::TRACE_LEN]; Self::NUM_COLS];

        // Rellenar columnas constantes sk (12..16) y comm (16..20) en todas las filas activas
        for row in 0..SPEND_ACTIVE_ROWS {
            for k in 0..4 {
                cols[12 + k][row] = sk_limbs[k];
                cols[16 + k][row] = comm_limbs[k];
            }
        }

        // Helper para volcar una permutación Poseidon2 de 32 filas en `base..base+32`
        let write_p2 = |cols: &mut [Vec<GoldilocksField>],
                        base: usize,
                        init: [GoldilocksField; POSEIDON2_WIDTH]| {
            let rows = poseidon2_trace_rows(init);
            for (offset, row) in rows.iter().enumerate() {
                for j in 0..POSEIDON2_WIDTH {
                    cols[j][base + offset] = row[j];
                }
            }
            [rows[31][0], rows[31][1], rows[31][2], rows[31][3]]
        };

        // Bloque 0 (filas 0..32): pk = Poseidon2(sk || 0 || DOMAIN_PK)
        let pk_init = [
            sk_limbs[0], sk_limbs[1], sk_limbs[2], sk_limbs[3],
            GoldilocksField::ZERO, GoldilocksField::ZERO, GoldilocksField::ZERO, GoldilocksField::ZERO,
            POSEIDON2_DOMAIN_PK[0], POSEIDON2_DOMAIN_PK[1], POSEIDON2_DOMAIN_PK[2], POSEIDON2_DOMAIN_PK[3],
        ];
        let pk_limbs = write_p2(&mut cols, 0, pk_init);
        debug_assert_eq!(pk_limbs, poseidon2_pubkey(&sk_limbs));

        // Bloque 1 (filas 32..64): leaf = Poseidon2(comm || pk || DOMAIN_LEAF)
        let leaf_init = [
            comm_limbs[0], comm_limbs[1], comm_limbs[2], comm_limbs[3],
            pk_limbs[0], pk_limbs[1], pk_limbs[2], pk_limbs[3],
            POSEIDON2_DOMAIN_LEAF[0], POSEIDON2_DOMAIN_LEAF[1], POSEIDON2_DOMAIN_LEAF[2], POSEIDON2_DOMAIN_LEAF[3],
        ];
        let mut cur = write_p2(&mut cols, 32, leaf_init);
        debug_assert_eq!(cur, poseidon2_leaf(&comm_limbs, &pk_limbs));

        // Bloques 2..34 (32 niveles Merkle Poseidon2)
        for d in 0..SPEND_MERKLE_DEPTH {
            let base = 64 + d * POSEIDON2_STEP_ROWS;
            let bit = ((leaf_index >> d) & 1) as u64;
            cols[20][base] = GoldilocksField(bit);
            let sib = merkle_siblings[d];
            let (left, right) = if bit == 0 { (cur, sib) } else { (sib, cur) };
            let node_init = [
                left[0], left[1], left[2], left[3],
                right[0], right[1], right[2], right[3],
                POSEIDON2_DOMAIN_MERKLE[0], POSEIDON2_DOMAIN_MERKLE[1],
                POSEIDON2_DOMAIN_MERKLE[2], POSEIDON2_DOMAIN_MERKLE[3],
            ];
            cur = write_p2(&mut cols, base, node_init);
            debug_assert_eq!(cur, poseidon2_merkle_node(&left, &right));
        }

        if cur != self.anchor_root {
            return Err(ZkError::InvalidRangeProof(
                "La ruta Merkle Poseidon2 no alcanza el anchor_root declarado".into(),
            ));
        }

        // Bloque 34 (filas 1088..1120): nullifier = Poseidon2(sk || comm || DOMAIN_NULLIFIER)
        let nf_base = 64 + SPEND_MERKLE_DEPTH * POSEIDON2_STEP_ROWS;
        let nf_init = [
            sk_limbs[0], sk_limbs[1], sk_limbs[2], sk_limbs[3],
            comm_limbs[0], comm_limbs[1], comm_limbs[2], comm_limbs[3],
            POSEIDON2_DOMAIN_NULLIFIER[0], POSEIDON2_DOMAIN_NULLIFIER[1],
            POSEIDON2_DOMAIN_NULLIFIER[2], POSEIDON2_DOMAIN_NULLIFIER[3],
        ];
        let nf_out = write_p2(&mut cols, nf_base, nf_init);
        debug_assert_eq!(nf_out, poseidon2_nullifier(&sk_limbs, &comm_limbs));
        if nf_out != self.nullifier {
            return Err(ZkError::InvalidRangeProof(
                "El nullifier derivado in-circuit no coincide con el nullifier público".into(),
            ));
        }

        // Relleno criptográfico de blinding ZK en filas 1120..2048 (928 filas)
        for col in &mut cols {
            for row in SPEND_ACTIVE_ROWS..Self::TRACE_LEN {
                col[row] = random_field(rng);
            }
        }
        Ok(cols)
    }

    fn block_bases() -> Vec<usize> {
        (0..SPEND_TOTAL_BLOCKS)
            .map(|b| b * POSEIDON2_STEP_ROWS)
            .collect()
    }
}

impl DeepAirCircuit for ConfidentialSpendAir {
    fn domain_tag(&self) -> &'static [u8] {
        DOMAIN_CONFIDENTIAL_SPEND_AIR
    }

    fn num_cols(&self) -> usize {
        Self::NUM_COLS
    }

    fn trace_len(&self) -> usize {
        Self::TRACE_LEN
    }

    fn num_quotient_segments(&self) -> usize {
        POSEIDON2_QUOTIENT_SEGMENTS
    }

    fn absorb_public_inputs(&self, transcript: &mut StarkTranscript) {
        for &a in &self.anchor_root {
            transcript.absorb_field(b"spend_anchor", a);
        }
        for &n in &self.nullifier {
            transcript.absorb_field(b"spend_nullifier", n);
        }
        if let Some(ref c) = self.bound_commitment {
            transcript.absorb_u64(b"spend_has_comm", 1);
            for &limb in c {
                transcript.absorb_field(b"spend_comm", limb);
            }
        } else {
            transcript.absorb_u64(b"spend_has_comm", 0);
        }
        transcript.absorb_bytes(b"spend_sighash", &self.sighash);
    }

    fn eval_constraints_on_coset(
        &self,
        trace_lde: &[Vec<GoldilocksField>],
        alpha: GoldilocksExt2,
        coset_shift: GoldilocksField,
    ) -> Vec<GoldilocksExt2> {
        let n = Self::TRACE_LEN;
        let lde_len = n * DEEP_AIR_BLOWUP;
        let bases = Self::block_bases();
        let (me_e, full_e, part_e, rc_e) = build_direct_poseidon2_selectors(&bases);

        let nf_base = 64 + SPEND_MERKLE_DEPTH * POSEIDON2_STEP_ROWS; // 1088
        let merkle_end_row = nf_base - 1; // 1087
        let nf_end_row = nf_base + 31; // 1119

        let const_e: Vec<(usize, GoldilocksField)> =
            (0..SPEND_ACTIVE_ROWS - 1).map(|r| (r, GoldilocksField::ONE)).collect();
        let merkle_start_e: Vec<(usize, GoldilocksField)> = (0..SPEND_MERKLE_DEPTH)
            .map(|d| (64 + d * POSEIDON2_STEP_ROWS, GoldilocksField::ONE))
            .collect();
        let merkle_step_prev_e: Vec<(usize, GoldilocksField)> = (0..SPEND_MERKLE_DEPTH)
            .map(|d| (64 + d * POSEIDON2_STEP_ROWS - 1, GoldilocksField::ONE))
            .collect();

        let sel_me = sparse_poly_on_coset(n, &me_e, coset_shift);
        let sel_full = sparse_poly_on_coset(n, &full_e, coset_shift);
        let sel_part = sparse_poly_on_coset(n, &part_e, coset_shift);
        let rc_coset: [Vec<GoldilocksField>; 12] =
            std::array::from_fn(|j| sparse_poly_on_coset(n, &rc_e[j], coset_shift));
        let sel_const = sparse_poly_on_coset(n, &const_e, coset_shift);
        let sel_m_start = sparse_poly_on_coset(n, &merkle_start_e, coset_shift);
        let sel_m_prev = sparse_poly_on_coset(n, &merkle_step_prev_e, coset_shift);
        let l0 = sparse_poly_on_coset(n, &[(0, GoldilocksField::ONE)], coset_shift);
        let l31 = sparse_poly_on_coset(n, &[(31, GoldilocksField::ONE)], coset_shift);
        let l32 = sparse_poly_on_coset(n, &[(32, GoldilocksField::ONE)], coset_shift);
        let l_m_end = sparse_poly_on_coset(n, &[(merkle_end_row, GoldilocksField::ONE)], coset_shift);
        let l_nf_start = sparse_poly_on_coset(n, &[(nf_base, GoldilocksField::ONE)], coset_shift);
        let l_nf_end = sparse_poly_on_coset(n, &[(nf_end_row, GoldilocksField::ONE)], coset_shift);

        let mut ap = [GoldilocksExt2::ONE; Self::NUM_CONSTRAINTS];
        for k in 1..Self::NUM_CONSTRAINTS {
            ap[k] = ap[k - 1] * alpha;
        }

        let mut out = Vec::with_capacity(lde_len);
        for i in 0..lde_len {
            let next_i = (i + DEEP_AIR_BLOWUP) % lde_len;
            let mut sum = GoldilocksExt2::ZERO;
            let mut idx = 0usize;

            let s_curr: [GoldilocksField; 12] = std::array::from_fn(|j| trace_lde[j][i]);
            let s_next: [GoldilocksField; 12] = std::array::from_fn(|j| trace_lde[j][next_i]);

            // 0..12: Transición Poseidon2 (M_E init, rondas completas, rondas parciales)
            let mut me_state = s_curr;
            apply_external_matrix_base(&mut me_state);
            let mut full_state = [GoldilocksField::ZERO; 12];
            for j in 0..12 {
                full_state[j] = (s_curr[j] + rc_coset[j][i]).pow7();
            }
            apply_external_matrix_base(&mut full_state);
            let mut part_state = s_curr;
            part_state[0] = (s_curr[0] + rc_coset[0][i]).pow7();
            apply_internal_matrix_base(&mut part_state);

            let f_me = sel_me[i];
            let f_full = sel_full[i];
            let f_part = sel_part[i];
            for j in 0..12 {
                let c = f_me * (s_next[j] - me_state[j])
                    + f_full * (s_next[j] - full_state[j])
                    + f_part * (s_next[j] - part_state[j]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 12..20: Constancia de sk[0..4] y comm[0..4] a lo largo de todas las filas activas
            let f_const = sel_const[i];
            for k in 0..8 {
                let c = f_const * (trace_lde[12 + k][next_i] - trace_lde[12 + k][i]);
                sum = sum + ap[idx].mul_base(c);
                idx += 1;
            }

            // 20..32: Fila 0 (pk init): s[0..4]==sk, s[4..8]==0, s[8..12]==DOMAIN_PK
            let f0 = l0[i];
            for k in 0..4 {
                sum = sum + ap[idx].mul_base(f0 * (s_curr[k] - trace_lde[12 + k][i]));
                idx += 1;
            }
            for k in 0..4 {
                sum = sum + ap[idx].mul_base(f0 * s_curr[4 + k]);
                idx += 1;
            }
            for k in 0..4 {
                sum = sum + ap[idx].mul_base(f0 * (s_curr[8 + k] - POSEIDON2_DOMAIN_PK[k]));
                idx += 1;
            }

            // 32..36: Transición fila 31 -> 32: leaf_init s[4..8] == pk (s_curr[0..4] en fila 31)
            let f31 = l31[i];
            for k in 0..4 {
                sum = sum + ap[idx].mul_base(f31 * (s_next[4 + k] - s_curr[k]));
                idx += 1;
            }

            // 36..44: Fila 32 (leaf init): s[0..4]==comm, s[8..12]==DOMAIN_LEAF
            let f32 = l32[i];
            for k in 0..4 {
                sum = sum + ap[idx].mul_base(f32 * (s_curr[k] - trace_lde[16 + k][i]));
                idx += 1;
            }
            for k in 0..4 {
                sum = sum + ap[idx].mul_base(f32 * (s_curr[8 + k] - POSEIDON2_DOMAIN_LEAF[k]));
                idx += 1;
            }

            // 44..49: Inicio de cada nivel Merkle: dir*(dir-1)==0 y s[8..12]==DOMAIN_MERKLE
            let fm_s = sel_m_start[i];
            let dir_curr = trace_lde[20][i];
            sum = sum + ap[idx].mul_base(fm_s * dir_curr * (dir_curr - GoldilocksField::ONE));
            idx += 1;
            for k in 0..4 {
                sum = sum + ap[idx].mul_base(fm_s * (s_curr[8 + k] - POSEIDON2_DOMAIN_MERKLE[k]));
                idx += 1;
            }

            // 49..57: Enlace Merkle en fila base-1 -> base:
            //   (1 - dir_next) * (s_next[0..4] - s_curr[0..4]) == 0
            //   dir_next       * (s_next[4..8] - s_curr[0..4]) == 0
            let fm_p = sel_m_prev[i];
            let dir_next = trace_lde[20][next_i];
            let one_minus_dir = GoldilocksField::ONE - dir_next;
            for k in 0..4 {
                sum = sum + ap[idx].mul_base(fm_p * one_minus_dir * (s_next[k] - s_curr[k]));
                idx += 1;
            }
            for k in 0..4 {
                sum = sum + ap[idx].mul_base(fm_p * dir_next * (s_next[4 + k] - s_curr[k]));
                idx += 1;
            }

            // 57..61: Frontera Merkle en fila 1087 (anchor_root) + init Nullifier en fila 1088
            // (combinando por filas disjuntas en el mismo slot para mantener vector compacto)
            let fm_end = l_m_end[i];
            let fnf_s = l_nf_start[i];
            let fnf_e = l_nf_end[i];
            for k in 0..4 {
                let c_anchor = fm_end * (s_curr[k] - self.anchor_root[k]);
                let c_nf_sk = fnf_s * (s_curr[k] - trace_lde[12 + k][i]);
                let c_nf_comm = fnf_s * (s_curr[4 + k] - trace_lde[16 + k][i]);
                let c_nf_dom = fnf_s * (s_curr[8 + k] - POSEIDON2_DOMAIN_NULLIFIER[k]);
                let c_nf_out = fnf_e * (s_curr[k] - self.nullifier[k]);
                // Como fm_end, fnf_s y fnf_e son filas disjuntas, solo los separamos en constraints propios:
                // aquí usamos c_anchor en 57..61 y los otros abajo (wait: idx 61..65)
                let _ = (c_nf_sk, c_nf_comm, c_nf_dom, c_nf_out);
                sum = sum + ap[idx].mul_base(c_anchor);
                idx += 1;
            }

            // 61..65: Frontera de Nullifier + init Nullifier + opcional bound_commitment en filas disjuntas
            // Para máxima solidez algebraica (sin combinar restricciones de la misma fila), cada k tiene
            // su propia potencia de alpha en filas disjuntas:
            //   - fila 1088 (fnf_s): s[0..4]==sk, s[4..8]==comm, s[8..12]==DOMAIN_NULLIFIER (usamos potencias extra)
            // Usamos alpha adicional vía Horner para mantener 100% separación lineal en la misma fila!
            let mut tail_nf_s = GoldilocksExt2::ZERO;
            let mut a_pow = ap[61];
            for k in 0..4 {
                tail_nf_s = tail_nf_s + a_pow.mul_base(fnf_s * (s_curr[k] - trace_lde[12 + k][i]));
                a_pow = a_pow * alpha;
            }
            for k in 0..4 {
                tail_nf_s = tail_nf_s + a_pow.mul_base(fnf_s * (s_curr[4 + k] - trace_lde[16 + k][i]));
                a_pow = a_pow * alpha;
            }
            for k in 0..4 {
                tail_nf_s =
                    tail_nf_s + a_pow.mul_base(fnf_s * (s_curr[8 + k] - POSEIDON2_DOMAIN_NULLIFIER[k]));
                a_pow = a_pow * alpha;
            }
            for k in 0..4 {
                tail_nf_s = tail_nf_s + a_pow.mul_base(fnf_e * (s_curr[k] - self.nullifier[k]));
                a_pow = a_pow * alpha;
            }
            if let Some(ref bound_c) = self.bound_commitment {
                for k in 0..4 {
                    tail_nf_s = tail_nf_s + a_pow.mul_base(f32 * (trace_lde[16 + k][i] - bound_c[k]));
                    a_pow = a_pow * alpha;
                }
            }
            sum = sum + tail_nf_s;
            out.push(sum);
        }
        out
    }

    fn eval_constraints_at_ood(
        &self,
        z: GoldilocksExt2,
        curr: &[GoldilocksExt2],
        next: &[GoldilocksExt2],
        alpha: GoldilocksExt2,
    ) -> GoldilocksExt2 {
        let n = Self::TRACE_LEN;
        let z_h_at_z = z.pow(n as u64) - GoldilocksExt2::ONE;
        let lag = precompute_lagrange_table(z, z_h_at_z, n, SPEND_ACTIVE_ROWS);

        let bases = Self::block_bases();
        let (me_e, full_e, part_e, rc_e) = build_direct_poseidon2_selectors(&bases);

        let nf_base = 64 + SPEND_MERKLE_DEPTH * POSEIDON2_STEP_ROWS;
        let merkle_end_row = nf_base - 1;
        let nf_end_row = nf_base + 31;

        let f_me = sparse_from_lagrange(&lag, &me_e);
        let f_full = sparse_from_lagrange(&lag, &full_e);
        let f_part = sparse_from_lagrange(&lag, &part_e);
        let rc_ood: [GoldilocksExt2; 12] =
            std::array::from_fn(|j| sparse_from_lagrange(&lag, &rc_e[j]));

        let mut f_const = GoldilocksExt2::ZERO;
        for r in 0..SPEND_ACTIVE_ROWS - 1 {
            f_const = f_const + lag[r];
        }
        let mut fm_s = GoldilocksExt2::ZERO;
        let mut fm_p = GoldilocksExt2::ZERO;
        for d in 0..SPEND_MERKLE_DEPTH {
            let b = 64 + d * POSEIDON2_STEP_ROWS;
            fm_s = fm_s + lag[b];
            fm_p = fm_p + lag[b - 1];
        }
        let f0 = lag[0];
        let f31 = lag[31];
        let f32 = lag[32];
        let fm_end = lag[merkle_end_row];
        let fnf_s = lag[nf_base];
        let fnf_e = lag[nf_end_row];

        let mut ap = [GoldilocksExt2::ONE; Self::NUM_CONSTRAINTS];
        for k in 1..Self::NUM_CONSTRAINTS {
            ap[k] = ap[k - 1] * alpha;
        }

        let s_curr: [GoldilocksExt2; 12] = std::array::from_fn(|j| curr[j]);
        let s_next: [GoldilocksExt2; 12] = std::array::from_fn(|j| next[j]);

        let mut sum = GoldilocksExt2::ZERO;
        let mut idx = 0usize;

        // 0..12: Poseidon2
        let mut me_state = s_curr;
        apply_external_matrix_ext2(&mut me_state);
        let mut full_state = [GoldilocksExt2::ZERO; 12];
        for j in 0..12 {
            full_state[j] = (s_curr[j] + rc_ood[j]).pow7();
        }
        apply_external_matrix_ext2(&mut full_state);
        let mut part_state = s_curr;
        part_state[0] = (s_curr[0] + rc_ood[0]).pow7();
        apply_internal_matrix_ext2(&mut part_state);

        for j in 0..12 {
            let c = f_me * (s_next[j] - me_state[j])
                + f_full * (s_next[j] - full_state[j])
                + f_part * (s_next[j] - part_state[j]);
            sum = sum + ap[idx] * c;
            idx += 1;
        }

        // 12..20: Constancia sk/comm
        for k in 0..8 {
            sum = sum + ap[idx] * f_const * (next[12 + k] - curr[12 + k]);
            idx += 1;
        }

        // 20..32: Fila 0 (pk init)
        for k in 0..4 {
            sum = sum + ap[idx] * f0 * (s_curr[k] - curr[12 + k]);
            idx += 1;
        }
        for k in 0..4 {
            sum = sum + ap[idx] * f0 * s_curr[4 + k];
            idx += 1;
        }
        for k in 0..4 {
            sum = sum + ap[idx] * f0 * (s_curr[8 + k] - GoldilocksExt2::from_base(POSEIDON2_DOMAIN_PK[k]));
            idx += 1;
        }

        // 32..36: Fila 31 -> 32
        for k in 0..4 {
            sum = sum + ap[idx] * f31 * (s_next[4 + k] - s_curr[k]);
            idx += 1;
        }

        // 36..44: Fila 32 (leaf init)
        for k in 0..4 {
            sum = sum + ap[idx] * f32 * (s_curr[k] - curr[16 + k]);
            idx += 1;
        }
        for k in 0..4 {
            sum = sum
                + ap[idx] * f32 * (s_curr[8 + k] - GoldilocksExt2::from_base(POSEIDON2_DOMAIN_LEAF[k]));
            idx += 1;
        }

        // 44..49: Inicio Merkle
        let dir_curr = curr[20];
        sum = sum + ap[idx] * fm_s * dir_curr * (dir_curr - GoldilocksExt2::ONE);
        idx += 1;
        for k in 0..4 {
            sum = sum
                + ap[idx] * fm_s * (s_curr[8 + k] - GoldilocksExt2::from_base(POSEIDON2_DOMAIN_MERKLE[k]));
            idx += 1;
        }

        // 49..57: Enlace Merkle
        let dir_next = next[20];
        let one_minus_dir = GoldilocksExt2::ONE - dir_next;
        for k in 0..4 {
            sum = sum + ap[idx] * fm_p * one_minus_dir * (s_next[k] - s_curr[k]);
            idx += 1;
        }
        for k in 0..4 {
            sum = sum + ap[idx] * fm_p * dir_next * (s_next[4 + k] - s_curr[k]);
            idx += 1;
        }

        // 57..61: Anchor root
        for k in 0..4 {
            sum = sum
                + ap[idx] * fm_end * (s_curr[k] - GoldilocksExt2::from_base(self.anchor_root[k]));
            idx += 1;
        }

        // 61..: Nullifier init + Nullifier output + bound_commitment
        let mut a_pow = ap[61];
        for k in 0..4 {
            sum = sum + a_pow * fnf_s * (s_curr[k] - curr[12 + k]);
            a_pow = a_pow * alpha;
        }
        for k in 0..4 {
            sum = sum + a_pow * fnf_s * (s_curr[4 + k] - curr[16 + k]);
            a_pow = a_pow * alpha;
        }
        for k in 0..4 {
            sum = sum
                + a_pow * fnf_s * (s_curr[8 + k] - GoldilocksExt2::from_base(POSEIDON2_DOMAIN_NULLIFIER[k]));
            a_pow = a_pow * alpha;
        }
        for k in 0..4 {
            sum = sum
                + a_pow * fnf_e * (s_curr[k] - GoldilocksExt2::from_base(self.nullifier[k]));
            a_pow = a_pow * alpha;
        }
        if let Some(ref bound_c) = self.bound_commitment {
            for k in 0..4 {
                sum = sum + a_pow * f32 * (curr[16 + k] - GoldilocksExt2::from_base(bound_c[k]));
                a_pow = a_pow * alpha;
            }
        }
        sum
    }
}

/// Prueba STARK completa de gasto anónimo (membresía Merkle Poseidon2 + derivación de Nullifier in-circuit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfidentialSpendProof {
    pub anchor_root: [GoldilocksField; 4],
    pub nullifier: [GoldilocksField; 4],
    pub bound_commitment: Option<[GoldilocksField; 4]>,
    pub deep_proof: DeepAirProof,
}

impl ConfidentialSpendProof {
    pub fn prove<R: RngCore + CryptoRng>(
        sk_limbs: [GoldilocksField; 4],
        comm_limbs: [GoldilocksField; 4],
        merkle_siblings: &[[GoldilocksField; 4]; SPEND_MERKLE_DEPTH],
        leaf_index: u64,
        anchor_root: [GoldilocksField; 4],
        bind_commitment: bool,
        sighash: &[u8],
        rng: &mut R,
    ) -> Result<Self, ZkError> {
        let nullifier = poseidon2_nullifier(&sk_limbs, &comm_limbs);
        let bound_commitment = if bind_commitment {
            Some(comm_limbs)
        } else {
            None
        };
        let circuit =
            ConfidentialSpendAir::new(anchor_root, nullifier, bound_commitment, sighash.to_vec());
        let trace = circuit.build_trace(sk_limbs, comm_limbs, merkle_siblings, leaf_index, rng)?;
        let deep_proof = prove_deep_air(&circuit, &trace)?;
        Ok(Self {
            anchor_root,
            nullifier,
            bound_commitment,
            deep_proof,
        })
    }

    pub fn verify(
        &self,
        expected_anchor: &[GoldilocksField; 4],
        expected_nullifier: &[GoldilocksField; 4],
        expected_commitment: Option<&[GoldilocksField; 4]>,
        sighash: &[u8],
    ) -> Result<(), ZkError> {
        if &self.anchor_root != expected_anchor || &self.nullifier != expected_nullifier {
            return Err(ZkError::InvalidRangeProof(
                "anchor_root o nullifier no coincide en ConfidentialSpendProof".into(),
            ));
        }
        if self.bound_commitment.as_ref() != expected_commitment.copied().as_ref() {
            return Err(ZkError::InvalidRangeProof(
                "bound_commitment no coincide en ConfidentialSpendProof".into(),
            ));
        }
        let circuit = ConfidentialSpendAir::new(
            self.anchor_root,
            self.nullifier,
            self.bound_commitment,
            sighash.to_vec(),
        );
        verify_deep_air(&circuit, &self.deep_proof)
    }
}
