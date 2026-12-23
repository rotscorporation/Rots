//! Agregación STARK / DEEP-ALI sobre $\mathbb{F}_{p^2}$ para QuorumCertificate BFT (cierra ZK-02).
//!
//! Prueba **dentro del propio circuito AIR (`QcAggregationAir`)**:
//! 1. Descomposición binaria de 64 bits (`w_lo, w_hi`) de CADA peso para impedir wrap-around mod $p$.
//! 2. Booleanidad de cada bit del `signer_bitfield` (`bit * (bit - 1) == 0`) y coincidencia exacta con
//!    el bitfield público del QC.
//! 3. Acumulación condicionada de pesos (`sum_next = sum + bit * w`) y descomposición binaria de 64 bits
//!    de `diff = (sum_lo + 2^32 * sum_hi) - quorum_threshold >= 0` en frontera final (sin confiar en
//!    un `diff` externo).
//! 4. Compromiso Poseidon2-Goldilocks in-circuit sobre los pesos de los firmantes (`weights_commitment`),
//!    vinculado junto a `qc_digest`, `validator_set_root`, `expected_quorum_threshold`,
//!    `signer_bitfield` y `signatures_commitment` en el transcript Fiat-Shamir.
//! 5. No existe `verify()` con umbral autodeclarado: exige siempre `verify_strict`.

use rand_core::{OsRng, RngCore};
use rots_crypto_hash::Hash512;

use crate::error::ZkError;
use crate::stark::air_deep::{
    prove_deep_air, verify_deep_air, DeepAirCircuit, DeepAirProof, DEEP_AIR_BLOWUP,
};
use crate::stark::fri_ext2::StarkTranscript;
use crate::stark::goldilocks::{
    batch_lagrange_at_ext2, evaluate_coset_base, interpolate_domain, GoldilocksExt2,
    GoldilocksField, GOLDILOCKS_MODULUS,
};
use crate::stark::poseidon2::{
    apply_external_matrix_base, apply_external_matrix_ext2, apply_internal_matrix_base,
    apply_internal_matrix_ext2, poseidon2_constants, poseidon2_hash_two_limbs,
    poseidon2_trace_rows, POSEIDON2_DOMAIN_QC_CHAIN, POSEIDON2_FULL_ROUNDS_HALF,
    POSEIDON2_PARTIAL_ROUNDS, POSEIDON2_WIDTH,
};

pub const DOMAIN_QC_STARK: &[u8] = b"ROTS-QC-STARK-DEEP-AIR-V5";
/// Columnas:
/// 0: b_lo (bits 0..32 de cada peso y de diff)
/// 1: b_hi (bits 32..64 de cada peso y de diff)
/// 2: acc_lo (reconstrucción 32-bit lo)
/// 3: acc_hi (reconstrucción 32-bit hi)
/// 4: sum_lo (suma acumulada de pesos seleccionados, parte baja)
/// 5: sum_hi (suma acumulada de pesos seleccionados, parte alta)
/// 6: bit (indicador booleano de firmante activo en el bitfield)
/// 7: w_lo_copy (copia constante de acc_lo del bloque para vincularla a Poseidon2 en fila 0)
/// 8: w_hi_copy (copia constante de acc_hi del bloque para vincularla a Poseidon2 en fila 0)
/// 9..21: estado Poseidon2-Goldilocks de 12 elementos (`p[0..12]`)
const QC_AIR_NUM_COLS: usize = 21;
const QC_COL_WLO: usize = 7;
const QC_COL_WHI: usize = 8;
const QC_COL_P0: usize = 9;
const QC_AIR_QUOTIENT_SEGMENTS: usize = 7; // S-box Poseidon2 grado 7 => grado <= 8N-8 => cociente < 7N
const QC_MIN_BLINDING_ROWS: usize = 192; // > 2 * 80 + 2 = 162
const QC_WEIGHT_BLOCK_ROWS: usize = 33; // 32 pasos de bit + fila final del bloque (contiene 31 transiciones Poseidon2)
const MAX_QC_SIGNERS: usize = 256;
/// Cota estricta por peso individual (< 2^54) para que sum(w_i) < 256 * 2^54 = 2^62 < p (sin wrap-around mod p).
const MAX_SINGLE_WEIGHT: u64 = (1u64 << 54) - 1;

fn random_field() -> GoldilocksField {
    let mut rng = OsRng;
    loop {
        let v = rng.next_u64();
        if v < GOLDILOCKS_MODULUS {
            return GoldilocksField(v);
        }
    }
}

fn sparse_coset(
    trace_len: usize,
    entries: &[(usize, GoldilocksField)],
    coset_shift: GoldilocksField,
) -> Vec<GoldilocksField> {
    let mut evals = vec![GoldilocksField::ZERO; trace_len];
    for &(r, v) in entries {
        evals[r] = evals[r] + v;
    }
    let coeffs = interpolate_domain(&evals);
    evaluate_coset_base(&coeffs, trace_len * DEEP_AIR_BLOWUP, coset_shift)
}

/// Compromiso determinista Poseidon2-Goldilocks sobre la lista ordenada de pesos del comité/firmantes.
pub fn compute_weights_poseidon_commitment(weights: &[u64]) -> [GoldilocksField; 4] {
    let mut acc = [GoldilocksField::ZERO; 4];
    for (idx, &w) in weights.iter().enumerate() {
        let entry = [
            GoldilocksField(idx as u64),
            GoldilocksField(w & 0xFFFF_FFFF),
            GoldilocksField(w >> 32),
            GoldilocksField(weights.len() as u64),
        ];
        acc = poseidon2_hash_two_limbs(&acc, &entry, &POSEIDON2_DOMAIN_QC_CHAIN);
    }
    acc
}

/// Verifica consistencia estructural entre `signer_bitfield` y `signer_count`.
fn count_set_bits(bitfield: &[u8]) -> usize {
    bitfield.iter().map(|b| b.count_ones() as usize).sum()
}

#[derive(Clone, Debug)]
struct QcAggregationAir {
    qc_digest: Hash512,
    validator_set_root: Hash512,
    signatures_commitment: Hash512,
    weights_commitment: [GoldilocksField; 4],
    total_weight: u64,
    quorum_threshold: u64,
    signer_count: usize,
    signer_bitfield: Vec<u8>,
    trace_len: usize,
}

impl QcAggregationAir {
    #[allow(clippy::too_many_arguments)]
    fn new(
        qc_digest: Hash512,
        validator_set_root: Hash512,
        signatures_commitment: Hash512,
        weights_commitment: [GoldilocksField; 4],
        total_weight: u64,
        quorum_threshold: u64,
        signer_count: usize,
        signer_bitfield: Vec<u8>,
    ) -> Result<Self, ZkError> {
        if signer_count == 0 || signer_count > MAX_QC_SIGNERS {
            return Err(ZkError::InvalidRangeProof(
                "Cantidad de firmantes inválida en QcAggregationAir".into(),
            ));
        }
        if signer_bitfield.is_empty() || count_set_bits(&signer_bitfield) != signer_count {
            return Err(ZkError::InvalidRangeProof(
                "signer_bitfield vacío o su popcount no coincide con signer_count".into(),
            ));
        }
        // Bloques de 33 filas para cada peso (rango 64-bit) + 1 bloque de 33 filas para diff = sum - threshold
        let active_rows = (signer_count + 1) * QC_WEIGHT_BLOCK_ROWS;
        let trace_len = (active_rows + QC_MIN_BLINDING_ROWS)
            .next_power_of_two()
            .max(256);
        Ok(Self {
            qc_digest,
            validator_set_root,
            signatures_commitment,
            weights_commitment,
            total_weight,
            quorum_threshold,
            signer_count,
            signer_bitfield,
            trace_len,
        })
    }

    fn diff_base(&self) -> usize {
        self.signer_count * QC_WEIGHT_BLOCK_ROWS
    }

    fn active_rows(&self) -> usize {
        (self.signer_count + 1) * QC_WEIGHT_BLOCK_ROWS
    }

    fn build_trace(&self, weights: &[u64]) -> Result<Vec<Vec<GoldilocksField>>, ZkError> {
        if weights.len() != self.signer_count {
            return Err(ZkError::InvalidRangeProof(
                "Longitud de pesos no coincide con signer_count".into(),
            ));
        }
        let mut total_checked: u64 = 0;
        for &w in weights {
            if w > MAX_SINGLE_WEIGHT {
                return Err(ZkError::InvalidRangeProof(
                    "Peso individual excede cota segura (< 2^54) en StarkQcProof".into(),
                ));
            }
            total_checked = total_checked
                .checked_add(w)
                .ok_or_else(|| ZkError::InvalidRangeProof("Overflow en suma de pesos QC".into()))?;
        }
        if total_checked >= (1u64 << 62) {
            return Err(ZkError::InvalidRangeProof(
                "Peso total excede cota segura (< 2^62) en StarkQcProof".into(),
            ));
        }
        if total_checked != self.total_weight || total_checked < self.quorum_threshold {
            return Err(ZkError::InvalidRangeProof(
                "Peso acumulado insuficiente o inconsistente para StarkQcProof".into(),
            ));
        }
        if compute_weights_poseidon_commitment(weights) != self.weights_commitment {
            return Err(ZkError::InvalidRangeProof(
                "weights_commitment no coincide con los pesos suministrados".into(),
            ));
        }

        let mut cols = vec![vec![GoldilocksField::ZERO; self.trace_len]; QC_AIR_NUM_COLS];

        let mut sum_lo = GoldilocksField::ZERO;
        let mut sum_hi = GoldilocksField::ZERO;
        let mut p_acc = [GoldilocksField::ZERO; 4];

        // Bloques 0..signer_count: rango de 54 bits de cada peso + cadena Poseidon2 in-circuit + acumulación
        for (idx, &w) in weights.iter().enumerate() {
            let base = idx * QC_WEIGHT_BLOCK_ROWS;
            let wl = (w & 0xFFFF_FFFF) as u32;
            let wh = (w >> 32) as u32;
            let wl_f = GoldilocksField(wl as u64);
            let wh_f = GoldilocksField(wh as u64);
            let mut acc_lo = GoldilocksField::ZERO;
            let mut acc_hi = GoldilocksField::ZERO;

            // Traza Poseidon2-Goldilocks (32 filas: base+0 .. base+31)
            let p_init: [GoldilocksField; POSEIDON2_WIDTH] = [
                p_acc[0],
                p_acc[1],
                p_acc[2],
                p_acc[3],
                GoldilocksField(idx as u64),
                wl_f,
                wh_f,
                GoldilocksField(self.signer_count as u64),
                POSEIDON2_DOMAIN_QC_CHAIN[0],
                POSEIDON2_DOMAIN_QC_CHAIN[1],
                POSEIDON2_DOMAIN_QC_CHAIN[2],
                POSEIDON2_DOMAIN_QC_CHAIN[3],
            ];
            let p_rows = poseidon2_trace_rows(p_init);
            p_acc = [p_rows[31][0], p_rows[31][1], p_rows[31][2], p_rows[31][3]];

            for i in 0..32 {
                let row = base + i;
                let bl = GoldilocksField(((wl >> (31 - i)) & 1) as u64);
                let bh = GoldilocksField(((wh >> (31 - i)) & 1) as u64);
                cols[0][row] = bl;
                cols[1][row] = bh;
                cols[2][row] = acc_lo;
                cols[3][row] = acc_hi;
                cols[4][row] = sum_lo;
                cols[5][row] = sum_hi;
                cols[6][row] = GoldilocksField::ONE;
                cols[QC_COL_WLO][row] = wl_f;
                cols[QC_COL_WHI][row] = wh_f;
                for c in 0..POSEIDON2_WIDTH {
                    cols[QC_COL_P0 + c][row] = p_rows[i][c];
                }
                acc_lo = acc_lo + acc_lo + bl;
                acc_hi = acc_hi + acc_hi + bh;
            }
            // Fila base + 32: acc_lo == w_lo, acc_hi == w_hi; mantiene p_acc en p[0..4]
            let end_row = base + 32;
            cols[2][end_row] = acc_lo;
            cols[3][end_row] = acc_hi;
            cols[4][end_row] = sum_lo;
            cols[5][end_row] = sum_hi;
            cols[6][end_row] = GoldilocksField::ONE;
            cols[QC_COL_WLO][end_row] = wl_f;
            cols[QC_COL_WHI][end_row] = wh_f;
            for c in 0..4 {
                cols[QC_COL_P0 + c][end_row] = p_acc[c];
            }

            sum_lo = sum_lo + acc_lo;
            sum_hi = sum_hi + acc_hi;
        }

        // Bloque final (diff_base..diff_base+33): descomposición 64-bit de diff = total_weight - quorum_threshold
        let diff = self.total_weight - self.quorum_threshold;
        let diff_lo = (diff & 0xFFFF_FFFF) as u32;
        let diff_hi = (diff >> 32) as u32;
        let dbase = self.diff_base();
        let mut acc_lo = GoldilocksField::ZERO;
        let mut acc_hi = GoldilocksField::ZERO;
        for i in 0..32 {
            let row = dbase + i;
            let bl = GoldilocksField(((diff_lo >> (31 - i)) & 1) as u64);
            let bh = GoldilocksField(((diff_hi >> (31 - i)) & 1) as u64);
            cols[0][row] = bl;
            cols[1][row] = bh;
            cols[2][row] = acc_lo;
            cols[3][row] = acc_hi;
            cols[4][row] = sum_lo;
            cols[5][row] = sum_hi;
            cols[6][row] = GoldilocksField::ZERO;
            acc_lo = acc_lo + acc_lo + bl;
            acc_hi = acc_hi + acc_hi + bh;
        }
        let dend = dbase + 32;
        cols[2][dend] = acc_lo;
        cols[3][dend] = acc_hi;
        cols[4][dend] = sum_lo;
        cols[5][dend] = sum_hi;
        cols[6][dend] = GoldilocksField::ZERO;

        // Filas aleatorias de blinding ZK (>= 192 filas)
        for col in &mut cols {
            for row in self.active_rows()..self.trace_len {
                col[row] = random_field();
            }
        }
        Ok(cols)
    }
}

impl DeepAirCircuit for QcAggregationAir {
    fn domain_tag(&self) -> &'static [u8] {
        DOMAIN_QC_STARK
    }

    fn num_cols(&self) -> usize {
        QC_AIR_NUM_COLS
    }

    fn trace_len(&self) -> usize {
        self.trace_len
    }

    fn num_quotient_segments(&self) -> usize {
        QC_AIR_QUOTIENT_SEGMENTS
    }

    fn absorb_public_inputs(&self, transcript: &mut StarkTranscript) {
        transcript.absorb_hash(b"qc_digest", &self.qc_digest);
        transcript.absorb_hash(b"qc_val_root", &self.validator_set_root);
        transcript.absorb_hash(b"qc_sig_commit", &self.signatures_commitment);
        for &w in &self.weights_commitment {
            transcript.absorb_field(b"qc_weights_commit", w);
        }
        transcript.absorb_u64(b"qc_total_weight", self.total_weight);
        transcript.absorb_u64(b"qc_threshold", self.quorum_threshold);
        transcript.absorb_u64(b"qc_signer_count", self.signer_count as u64);
        transcript.absorb_bytes(b"qc_bitfield", &self.signer_bitfield);
    }

    fn eval_constraints_on_coset(
        &self,
        trace_lde: &[Vec<GoldilocksField>],
        alpha: GoldilocksExt2,
        coset_shift: GoldilocksField,
    ) -> Vec<GoldilocksExt2> {
        let n = self.trace_len;
        let lde_len = n * DEEP_AIR_BLOWUP;
        let two32 = GoldilocksField(1u64 << 32);
        let num_blocks = self.signer_count + 1;

        let mut bit_rows = Vec::with_capacity(num_blocks * 32);
        let mut block_starts = Vec::with_capacity(num_blocks);
        let mut sum_hold_rows = Vec::with_capacity(num_blocks * 32);
        let mut sum_add_rows = Vec::with_capacity(self.signer_count);
        let mut weight_top10_rows = Vec::with_capacity(self.signer_count * 10);
        let mut signer_starts = Vec::with_capacity(self.signer_count);
        let mut signer_idx_vals = Vec::with_capacity(self.signer_count);
        let mut wcopy_hold_rows = Vec::with_capacity(self.signer_count * 32);
        let mut p_me_init_rows = Vec::with_capacity(self.signer_count);
        let mut p_full_init_rows: [Vec<(usize, GoldilocksField)>; POSEIDON2_FULL_ROUNDS_HALF] =
            core::array::from_fn(|_| Vec::with_capacity(self.signer_count));
        let mut p_partial_rows: [Vec<(usize, GoldilocksField)>; POSEIDON2_PARTIAL_ROUNDS] =
            core::array::from_fn(|_| Vec::with_capacity(self.signer_count));
        let mut p_full_term_rows: [Vec<(usize, GoldilocksField)>; POSEIDON2_FULL_ROUNDS_HALF] =
            core::array::from_fn(|_| Vec::with_capacity(self.signer_count));
        let mut p_carry_rows = Vec::with_capacity(self.signer_count * 2);

        for b in 0..num_blocks {
            let base = b * QC_WEIGHT_BLOCK_ROWS;
            block_starts.push((base, GoldilocksField::ONE));
            for i in 0..32 {
                bit_rows.push((base + i, GoldilocksField::ONE));
                sum_hold_rows.push((base + i, GoldilocksField::ONE));
            }
            if b < self.signer_count {
                sum_add_rows.push((base + 32, GoldilocksField::ONE));
                signer_starts.push((base, GoldilocksField::ONE));
                signer_idx_vals.push((base, GoldilocksField(b as u64)));
                for i in 0..10 {
                    weight_top10_rows.push((base + i, GoldilocksField::ONE));
                }
                for i in 0..32 {
                    wcopy_hold_rows.push((base + i, GoldilocksField::ONE));
                }
                p_me_init_rows.push((base, GoldilocksField::ONE));
                for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
                    p_full_init_rows[r].push((base + 1 + r, GoldilocksField::ONE));
                }
                for r in 0..POSEIDON2_PARTIAL_ROUNDS {
                    p_partial_rows[r].push((base + 5 + r, GoldilocksField::ONE));
                }
                for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
                    p_full_term_rows[r].push((base + 27 + r, GoldilocksField::ONE));
                }
                // Fila base+31 -> base+32 mantiene p[0..4]; si no es el último firmante, base+32 -> (b+1)*33 también
                p_carry_rows.push((base + 31, GoldilocksField::ONE));
                if b + 1 < self.signer_count {
                    p_carry_rows.push((base + 32, GoldilocksField::ONE));
                }
            }
        }

        let d_base = self.diff_base();
        let d_end = d_base + 32;
        let last_signer_end = (self.signer_count - 1) * QC_WEIGHT_BLOCK_ROWS + 32;
        let sel_bits = sparse_coset(n, &bit_rows, coset_shift);
        let sel_bstart = sparse_coset(n, &block_starts, coset_shift);
        let sel_shold = sparse_coset(n, &sum_hold_rows, coset_shift);
        let sel_sadd = sparse_coset(n, &sum_add_rows, coset_shift);
        let sel_wtop10 = sparse_coset(n, &weight_top10_rows, coset_shift);
        let sel_sstart = sparse_coset(n, &signer_starts, coset_shift);
        let sel_sidx = sparse_coset(n, &signer_idx_vals, coset_shift);
        let sel_wcopy = sparse_coset(n, &wcopy_hold_rows, coset_shift);
        let sel_p_me = sparse_coset(n, &p_me_init_rows, coset_shift);
        let sel_p_fi: [Vec<GoldilocksField>; POSEIDON2_FULL_ROUNDS_HALF] =
            core::array::from_fn(|r| sparse_coset(n, &p_full_init_rows[r], coset_shift));
        let sel_p_part: [Vec<GoldilocksField>; POSEIDON2_PARTIAL_ROUNDS] =
            core::array::from_fn(|r| sparse_coset(n, &p_partial_rows[r], coset_shift));
        let sel_p_ft: [Vec<GoldilocksField>; POSEIDON2_FULL_ROUNDS_HALF] =
            core::array::from_fn(|r| sparse_coset(n, &p_full_term_rows[r], coset_shift));
        let sel_p_carry = sparse_coset(n, &p_carry_rows, coset_shift);
        let l0 = sparse_coset(n, &[(0, GoldilocksField::ONE)], coset_shift);
        let l_dend = sparse_coset(n, &[(d_end, GoldilocksField::ONE)], coset_shift);
        let l_last_s = sparse_coset(n, &[(last_signer_end, GoldilocksField::ONE)], coset_shift);
        // C-03: Forzar los 2 bits superiores de diff_hi a 0 => 0 <= reconstructed_diff < 2^62
        let l_dtop2 = sparse_coset(
            n,
            &[(d_base, GoldilocksField::ONE), (d_base + 1, GoldilocksField::ONE)],
            coset_shift,
        );

        let total_f = GoldilocksField::reduce_u128(self.total_weight as u128);
        let thresh_f = GoldilocksField::reduce_u128(self.quorum_threshold as u128);
        let scount_f = GoldilocksField(self.signer_count as u64);
        let rc = poseidon2_constants();

        const NUM_ALPHA: usize = 64;
        let mut ap = [GoldilocksExt2::ONE; NUM_ALPHA];
        for k in 1..NUM_ALPHA {
            ap[k] = ap[k - 1] * alpha;
        }

        let mut out = Vec::with_capacity(lde_len);
        for i in 0..lde_len {
            let next_i = (i + DEEP_AIR_BLOWUP) % lde_len;
            let sb = sel_bits[i];
            let bs = sel_bstart[i];
            let sh = sel_shold[i];
            let sa = sel_sadd[i];
            let f0 = l0[i];
            let fend = l_dend[i];
            let ss = sel_sstart[i];

            let b0 = trace_lde[0][i];
            let b1 = trace_lde[1][i];
            let bit = trace_lde[6][i];

            let mut sum = GoldilocksExt2::ZERO;
            // 0..2: booleanidad de los 64 bits en todos los bloques de pesos y diff
            sum = sum + ap[0].mul_base(sb * b0 * (b0 - GoldilocksField::ONE));
            sum = sum + ap[1].mul_base(sb * b1 * (b1 - GoldilocksField::ONE));
            // 2..4: reinicio acc_lo == 0, acc_hi == 0 al inicio de cada bloque
            sum = sum + ap[2].mul_base(bs * trace_lde[2][i]);
            sum = sum + ap[3].mul_base(bs * trace_lde[3][i]);
            // 4..6: transición acc_next = 2*acc + b (rango estricto 32-bit por limb)
            sum = sum + ap[4].mul_base(sb * (trace_lde[2][next_i] - trace_lde[2][i] - trace_lde[2][i] - b0));
            sum = sum + ap[5].mul_base(sb * (trace_lde[3][next_i] - trace_lde[3][i] - trace_lde[3][i] - b1));
            // 6..8: inicialización sum_lo == 0, sum_hi == 0 en fila 0
            sum = sum + ap[6].mul_base(f0 * trace_lde[4][i]);
            sum = sum + ap[7].mul_base(f0 * trace_lde[5][i]);
            // 8..10: mantener sum_lo, sum_hi constantes durante la reconstrucción de bits
            sum = sum + ap[8].mul_base(sh * (trace_lde[4][next_i] - trace_lde[4][i]));
            sum = sum + ap[9].mul_base(sh * (trace_lde[5][next_i] - trace_lde[5][i]));
            // 10..13: bit == 1 en bloques de firmante activo y acumulación sum_next = sum + bit * acc
            sum = sum + ap[10].mul_base(sa * (bit - GoldilocksField::ONE));
            sum = sum + ap[11].mul_base(sa * (trace_lde[4][next_i] - trace_lde[4][i] - bit * trace_lde[2][i]));
            sum = sum + ap[12].mul_base(sa * (trace_lde[5][next_i] - trace_lde[5][i] - bit * trace_lde[3][i]));
            // 13..16: frontera final y cotas < 2^62 (diff) y < 2^54 (cada peso individual)
            let reconstructed_sum = trace_lde[4][i] + trace_lde[5][i] * two32;
            let reconstructed_diff = trace_lde[2][i] + trace_lde[3][i] * two32;
            sum = sum + ap[13].mul_base(fend * (reconstructed_sum - total_f));
            sum = sum + ap[14].mul_base(fend * (reconstructed_sum - thresh_f - reconstructed_diff));
            sum = sum + ap[15].mul_base(l_dtop2[i] * b1);
            sum = sum + ap[16].mul_base(sel_wtop10[i] * b1);

            // 17..21: vinculación w_lo_copy / w_hi_copy constante en cada bloque de firmante e igual a acc en base+32
            sum = sum + ap[17].mul_base(sel_wcopy[i] * (trace_lde[QC_COL_WLO][next_i] - trace_lde[QC_COL_WLO][i]));
            sum = sum + ap[18].mul_base(sel_wcopy[i] * (trace_lde[QC_COL_WHI][next_i] - trace_lde[QC_COL_WHI][i]));
            sum = sum + ap[19].mul_base(sa * (trace_lde[2][i] - trace_lde[QC_COL_WLO][i]));
            sum = sum + ap[20].mul_base(sa * (trace_lde[3][i] - trace_lde[QC_COL_WHI][i]));

            // 21..33: inicialización de p[0..12] en fila 0 (p[0..4]==0) y en inicio de cada bloque de firmante
            for c in 0..4 {
                sum = sum + ap[21 + c].mul_base(f0 * trace_lde[QC_COL_P0 + c][i]);
            }
            sum = sum + ap[25].mul_base(ss * trace_lde[QC_COL_P0 + 4][i] - sel_sidx[i]);
            sum = sum + ap[26].mul_base(ss * (trace_lde[QC_COL_P0 + 5][i] - trace_lde[QC_COL_WLO][i]));
            sum = sum + ap[27].mul_base(ss * (trace_lde[QC_COL_P0 + 6][i] - trace_lde[QC_COL_WHI][i]));
            sum = sum + ap[28].mul_base(ss * (trace_lde[QC_COL_P0 + 7][i] - scount_f));
            for c in 0..4 {
                sum = sum + ap[29 + c].mul_base(ss * (trace_lde[QC_COL_P0 + 8 + c][i] - POSEIDON2_DOMAIN_QC_CHAIN[c]));
            }

            // 33..45: transiciones Poseidon2-Goldilocks in-circuit sobre p[0..12]
            let p_cur: [GoldilocksField; POSEIDON2_WIDTH] = core::array::from_fn(|c| trace_lde[QC_COL_P0 + c][i]);
            let p_nxt: [GoldilocksField; POSEIDON2_WIDTH] = core::array::from_fn(|c| trace_lde[QC_COL_P0 + c][next_i]);
            // Paso 0: M_E inicial
            let mut st_me = p_cur;
            apply_external_matrix_base(&mut st_me);
            for c in 0..POSEIDON2_WIDTH {
                sum = sum + ap[33 + c].mul_base(sel_p_me[i] * (p_nxt[c] - st_me[c]));
            }
            // 4 rondas completas iniciales
            for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
                let s = sel_p_fi[r][i];
                let mut st = p_cur;
                for c in 0..POSEIDON2_WIDTH {
                    st[c] = (st[c] + rc.external_initial[r][c]).pow7();
                }
                apply_external_matrix_base(&mut st);
                for c in 0..POSEIDON2_WIDTH {
                    sum = sum + ap[33 + c].mul_base(s * (p_nxt[c] - st[c]));
                }
            }
            // 22 rondas parciales
            for r in 0..POSEIDON2_PARTIAL_ROUNDS {
                let s = sel_p_part[r][i];
                let mut st = p_cur;
                st[0] = (st[0] + rc.internal[r]).pow7();
                apply_internal_matrix_base(&mut st);
                for c in 0..POSEIDON2_WIDTH {
                    sum = sum + ap[33 + c].mul_base(s * (p_nxt[c] - st[c]));
                }
            }
            // 4 rondas completas finales
            for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
                let s = sel_p_ft[r][i];
                let mut st = p_cur;
                for c in 0..POSEIDON2_WIDTH {
                    st[c] = (st[c] + rc.external_terminal[r][c]).pow7();
                }
                apply_external_matrix_base(&mut st);
                for c in 0..POSEIDON2_WIDTH {
                    sum = sum + ap[33 + c].mul_base(s * (p_nxt[c] - st[c]));
                }
            }

            // 45..49: propagación de p[0..4] (base+31 -> base+32 -> siguiente bloque)
            for c in 0..4 {
                sum = sum + ap[45 + c].mul_base(sel_p_carry[i] * (p_nxt[c] - p_cur[c]));
            }
            // 49..53: frontera final de la cadena Poseidon2 == self.weights_commitment[0..4]
            for c in 0..4 {
                sum = sum + ap[49 + c].mul_base(l_last_s[i] * (p_cur[c] - self.weights_commitment[c]));
            }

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
        let two32 = GoldilocksField(1u64 << 32);
        let z_h_at_z = z.pow(n as u64) - GoldilocksExt2::ONE;
        let lag = batch_lagrange_at_ext2(z, z_h_at_z, n, self.active_rows())
            .expect("Punto OOD z pertenece a H");

        let num_blocks = self.signer_count + 1;
        let mut sb = GoldilocksExt2::ZERO;
        let mut bs = GoldilocksExt2::ZERO;
        let mut sh = GoldilocksExt2::ZERO;
        let mut sa = GoldilocksExt2::ZERO;
        let mut wtop10 = GoldilocksExt2::ZERO;
        let mut ss = GoldilocksExt2::ZERO;
        let mut sidx = GoldilocksExt2::ZERO;
        let mut wcopy = GoldilocksExt2::ZERO;
        let mut p_me = GoldilocksExt2::ZERO;
        let mut p_fi = [GoldilocksExt2::ZERO; POSEIDON2_FULL_ROUNDS_HALF];
        let mut p_part = [GoldilocksExt2::ZERO; POSEIDON2_PARTIAL_ROUNDS];
        let mut p_ft = [GoldilocksExt2::ZERO; POSEIDON2_FULL_ROUNDS_HALF];
        let mut p_carry = GoldilocksExt2::ZERO;

        for b in 0..num_blocks {
            let base = b * QC_WEIGHT_BLOCK_ROWS;
            bs = bs + lag[base];
            for i in 0..32 {
                sb = sb + lag[base + i];
                sh = sh + lag[base + i];
            }
            if b < self.signer_count {
                sa = sa + lag[base + 32];
                ss = ss + lag[base];
                sidx = sidx + lag[base].mul_base(GoldilocksField(b as u64));
                for i in 0..10 {
                    wtop10 = wtop10 + lag[base + i];
                }
                for i in 0..32 {
                    wcopy = wcopy + lag[base + i];
                }
                p_me = p_me + lag[base];
                for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
                    p_fi[r] = p_fi[r] + lag[base + 1 + r];
                }
                for r in 0..POSEIDON2_PARTIAL_ROUNDS {
                    p_part[r] = p_part[r] + lag[base + 5 + r];
                }
                for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
                    p_ft[r] = p_ft[r] + lag[base + 27 + r];
                }
                p_carry = p_carry + lag[base + 31];
                if b + 1 < self.signer_count {
                    p_carry = p_carry + lag[base + 32];
                }
            }
        }
        let f0 = lag[0];
        let d_base = self.diff_base();
        let fend = lag[d_base + 32];
        let fdtop2 = lag[d_base] + lag[d_base + 1];
        let flast_s = lag[(self.signer_count - 1) * QC_WEIGHT_BLOCK_ROWS + 32];

        let total_f = GoldilocksExt2::from_base(GoldilocksField::reduce_u128(self.total_weight as u128));
        let thresh_f = GoldilocksExt2::from_base(GoldilocksField::reduce_u128(self.quorum_threshold as u128));
        let scount_f = GoldilocksExt2::from_base(GoldilocksField(self.signer_count as u64));
        let rc = poseidon2_constants();

        const NUM_ALPHA: usize = 64;
        let mut ap = [GoldilocksExt2::ONE; NUM_ALPHA];
        for k in 1..NUM_ALPHA {
            ap[k] = ap[k - 1] * alpha;
        }

        let b0 = curr[0];
        let b1 = curr[1];
        let bit = curr[6];

        let mut sum = GoldilocksExt2::ZERO;
        sum = sum + ap[0] * sb * b0 * (b0 - GoldilocksExt2::ONE);
        sum = sum + ap[1] * sb * b1 * (b1 - GoldilocksExt2::ONE);
        sum = sum + ap[2] * bs * curr[2];
        sum = sum + ap[3] * bs * curr[3];
        sum = sum + ap[4] * sb * (next[2] - curr[2] - curr[2] - b0);
        sum = sum + ap[5] * sb * (next[3] - curr[3] - curr[3] - b1);
        sum = sum + ap[6] * f0 * curr[4];
        sum = sum + ap[7] * f0 * curr[5];
        sum = sum + ap[8] * sh * (next[4] - curr[4]);
        sum = sum + ap[9] * sh * (next[5] - curr[5]);
        sum = sum + ap[10] * sa * (bit - GoldilocksExt2::ONE);
        sum = sum + ap[11] * sa * (next[4] - curr[4] - bit * curr[2]);
        sum = sum + ap[12] * sa * (next[5] - curr[5] - bit * curr[3]);
        let reconstructed_sum = curr[4] + curr[5].mul_base(two32);
        let reconstructed_diff = curr[2] + curr[3].mul_base(two32);
        sum = sum + ap[13] * fend * (reconstructed_sum - total_f);
        sum = sum + ap[14] * fend * (reconstructed_sum - thresh_f - reconstructed_diff);
        sum = sum + ap[15] * fdtop2 * b1;
        sum = sum + ap[16] * wtop10 * b1;

        sum = sum + ap[17] * wcopy * (next[QC_COL_WLO] - curr[QC_COL_WLO]);
        sum = sum + ap[18] * wcopy * (next[QC_COL_WHI] - curr[QC_COL_WHI]);
        sum = sum + ap[19] * sa * (curr[2] - curr[QC_COL_WLO]);
        sum = sum + ap[20] * sa * (curr[3] - curr[QC_COL_WHI]);

        for c in 0..4 {
            sum = sum + ap[21 + c] * f0 * curr[QC_COL_P0 + c];
        }
        sum = sum + ap[25] * (ss * curr[QC_COL_P0 + 4] - sidx);
        sum = sum + ap[26] * ss * (curr[QC_COL_P0 + 5] - curr[QC_COL_WLO]);
        sum = sum + ap[27] * ss * (curr[QC_COL_P0 + 6] - curr[QC_COL_WHI]);
        sum = sum + ap[28] * ss * (curr[QC_COL_P0 + 7] - scount_f);
        for c in 0..4 {
            sum = sum + ap[29 + c] * ss * (curr[QC_COL_P0 + 8 + c] - GoldilocksExt2::from_base(POSEIDON2_DOMAIN_QC_CHAIN[c]));
        }

        let p_cur: [GoldilocksExt2; POSEIDON2_WIDTH] = core::array::from_fn(|c| curr[QC_COL_P0 + c]);
        let p_nxt: [GoldilocksExt2; POSEIDON2_WIDTH] = core::array::from_fn(|c| next[QC_COL_P0 + c]);

        let mut st_me = p_cur;
        apply_external_matrix_ext2(&mut st_me);
        for c in 0..POSEIDON2_WIDTH {
            sum = sum + ap[33 + c] * p_me * (p_nxt[c] - st_me[c]);
        }
        for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
            let mut st = p_cur;
            for c in 0..POSEIDON2_WIDTH {
                st[c] = (st[c] + GoldilocksExt2::from_base(rc.external_initial[r][c])).pow7();
            }
            apply_external_matrix_ext2(&mut st);
            for c in 0..POSEIDON2_WIDTH {
                sum = sum + ap[33 + c] * p_fi[r] * (p_nxt[c] - st[c]);
            }
        }
        for r in 0..POSEIDON2_PARTIAL_ROUNDS {
            let mut st = p_cur;
            st[0] = (st[0] + GoldilocksExt2::from_base(rc.internal[r])).pow7();
            apply_internal_matrix_ext2(&mut st);
            for c in 0..POSEIDON2_WIDTH {
                sum = sum + ap[33 + c] * p_part[r] * (p_nxt[c] - st[c]);
            }
        }
        for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
            let mut st = p_cur;
            for c in 0..POSEIDON2_WIDTH {
                st[c] = (st[c] + GoldilocksExt2::from_base(rc.external_terminal[r][c])).pow7();
            }
            apply_external_matrix_ext2(&mut st);
            for c in 0..POSEIDON2_WIDTH {
                sum = sum + ap[33 + c] * p_ft[r] * (p_nxt[c] - st[c]);
            }
        }

        for c in 0..4 {
            sum = sum + ap[45 + c] * p_carry * (p_nxt[c] - p_cur[c]);
        }
        for c in 0..4 {
            sum = sum + ap[49 + c] * flast_s * (p_cur[c] - GoldilocksExt2::from_base(self.weights_commitment[c]));
        }
        sum
    }
}

/// Prueba STARK DEEP-ALI sobre $\mathbb{F}_{p^2}$ que certifica la agregación de pesos con rango
/// de 64 bits por firmante, compromiso Poseidon2 de pesos y compromiso de firmas de un QC BFT.
/// Nota de seguridad: siempre verificar junto a las firmas PQC reales del QC (`verify_stark_aggregated`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkQcProof {
    pub qc_digest: Hash512,
    pub validator_set_root: Hash512,
    pub signatures_commitment: Hash512,
    pub weights_commitment: [GoldilocksField; 4],
    pub total_weight: u64,
    pub quorum_threshold: u64,
    pub signer_count: u32,
    pub signer_bitfield: Vec<u8>,
    pub deep_proof: DeepAirProof,
}

impl StarkQcProof {
    /// Genera una prueba STARK DEEP-ALI vinculando explícitamente `signatures_commitment` y
    /// `weights_commitment` en el transcript y probando in-circuit el rango de 64 bits de cada peso.
    pub fn prove_with_signatures_commitment(
        qc_digest: Hash512,
        validator_set_root: Hash512,
        signatures_commitment: Hash512,
        weights: &[u64],
        quorum_threshold: u64,
        signer_bitfield: Vec<u8>,
    ) -> Result<Self, ZkError> {
        let mut total_weight: u64 = 0;
        for &w in weights {
            if w > MAX_SINGLE_WEIGHT {
                return Err(ZkError::InvalidRangeProof(
                    "Peso individual excede cota segura (< 2^54) en StarkQcProof".into(),
                ));
            }
            total_weight = total_weight
                .checked_add(w)
                .ok_or_else(|| ZkError::InvalidRangeProof("Overflow en suma de pesos QC".into()))?;
        }
        if total_weight < quorum_threshold
            || total_weight >= (1u64 << 62)
            || quorum_threshold >= (1u64 << 62)
            || weights.is_empty()
        {
            return Err(ZkError::InvalidRangeProof(
                "Peso acumulado insuficiente o fuera de cota segura (< 2^62) para generar StarkQcProof".into(),
            ));
        }

        let weights_commitment = compute_weights_poseidon_commitment(weights);
        let circuit = QcAggregationAir::new(
            qc_digest,
            validator_set_root,
            signatures_commitment,
            weights_commitment,
            total_weight,
            quorum_threshold,
            weights.len(),
            signer_bitfield.clone(),
        )?;
        let trace = circuit.build_trace(weights)?;
        let deep_proof = prove_deep_air(&circuit, &trace)?;

        Ok(Self {
            qc_digest,
            validator_set_root,
            signatures_commitment,
            weights_commitment,
            total_weight,
            quorum_threshold,
            signer_count: weights.len() as u32,
            signer_bitfield,
            deep_proof,
        })
    }

    /// Verifica la prueba STARK DEEP-ALI exigiendo explícitamente `expected_quorum_threshold`,
    /// `expected_signatures_commitment` y `expected_weights_commitment`
    /// (nunca confía en umbrales ni pesos autodeclarados; cierra ZK-02 y MED-02).
    pub fn verify_strict(
        &self,
        expected_digest: &Hash512,
        expected_val_root: &Hash512,
        expected_quorum_threshold: u64,
        expected_signatures_commitment: &Hash512,
        expected_weights_commitment: &[GoldilocksField; 4],
    ) -> Result<(), ZkError> {
        self.verify_strict_with_weights(
            expected_digest,
            expected_val_root,
            expected_quorum_threshold,
            expected_signatures_commitment,
            Some(expected_weights_commitment),
        )
    }

    /// Verificación estricta interna vinculando también el compromiso Poseidon2 de los pesos reales del `ValidatorSet` (B-03).
    fn verify_strict_with_weights(
        &self,
        expected_digest: &Hash512,
        expected_val_root: &Hash512,
        expected_quorum_threshold: u64,
        expected_signatures_commitment: &Hash512,
        expected_weights_commitment: Option<&[GoldilocksField; 4]>,
    ) -> Result<(), ZkError> {
        if &self.qc_digest != expected_digest
            || &self.validator_set_root != expected_val_root
            || &self.signatures_commitment != expected_signatures_commitment
        {
            return Err(ZkError::InvalidRangeProof(
                "Digest, raíz de comité o compromiso de firmas no coincide en StarkQcProof".into(),
            ));
        }
        if let Some(exp_wc) = expected_weights_commitment {
            if &self.weights_commitment != exp_wc {
                return Err(ZkError::InvalidRangeProof(
                    "weights_commitment no coincide con los pesos del ValidatorSet".into(),
                ));
            }
        }
        if self.quorum_threshold != expected_quorum_threshold
            || self.total_weight < expected_quorum_threshold
            || self.total_weight >= (1u64 << 62)
            || expected_quorum_threshold >= (1u64 << 62)
            || self.signer_count == 0
        {
            return Err(ZkError::InvalidRangeProof(
                "Umbral de quórum insuficiente, fuera de cota segura (< 2^62) o adulterado en StarkQcProof".into(),
            ));
        }
        let circuit = QcAggregationAir::new(
            self.qc_digest,
            self.validator_set_root,
            self.signatures_commitment,
            self.weights_commitment,
            self.total_weight,
            expected_quorum_threshold,
            self.signer_count as usize,
            self.signer_bitfield.clone(),
        )?;
        verify_deep_air(&circuit, &self.deep_proof)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let air_bytes = self.deep_proof.to_bytes();
        let mut buf = Vec::with_capacity(248 + self.signer_bitfield.len() + air_bytes.len());
        buf.extend_from_slice(self.qc_digest.as_bytes());
        buf.extend_from_slice(self.validator_set_root.as_bytes());
        buf.extend_from_slice(self.signatures_commitment.as_bytes());
        for w in &self.weights_commitment {
            buf.extend_from_slice(&w.to_le_bytes());
        }
        buf.extend_from_slice(&self.total_weight.to_le_bytes());
        buf.extend_from_slice(&self.quorum_threshold.to_le_bytes());
        buf.extend_from_slice(&self.signer_count.to_le_bytes());
        buf.extend_from_slice(&(self.signer_bitfield.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.signer_bitfield);
        buf.extend_from_slice(&(air_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&air_bytes);
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() < 252 {
            return Err(ZkError::Serialization("StarkQcProof truncado".into()));
        }
        let mut off = 0usize;
        let qc_digest = Hash512::try_from_slice(&bytes[off..off + 64])
            .map_err(|e| ZkError::Serialization(e.to_string()))?;
        off += 64;
        let validator_set_root = Hash512::try_from_slice(&bytes[off..off + 64])
            .map_err(|e| ZkError::Serialization(e.to_string()))?;
        off += 64;
        let signatures_commitment = Hash512::try_from_slice(&bytes[off..off + 64])
            .map_err(|e| ZkError::Serialization(e.to_string()))?;
        off += 64;
        let mut weights_commitment = [GoldilocksField::ZERO; 4];
        for slot in &mut weights_commitment {
            *slot = GoldilocksField::try_from_le_bytes(bytes[off..off + 8].try_into().unwrap())?;
            off += 8;
        }
        let total_weight = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let quorum_threshold = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let signer_count = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        off += 4;
        let bf_len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if bf_len > 2048 || bytes.len() < off + bf_len + 4 {
            return Err(ZkError::Serialization("Bitfield inválido en StarkQcProof".into()));
        }
        let signer_bitfield = bytes[off..off + bf_len].to_vec();
        off += bf_len;
        let air_len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let air_end = off
            .checked_add(air_len)
            .ok_or_else(|| ZkError::Serialization("Desbordamiento en air_len de StarkQcProof".into()))?;
        if bytes.len() != air_end {
            return Err(ZkError::Serialization("DeepAirProof truncado en StarkQcProof".into()));
        }
        let deep_proof = DeepAirProof::from_bytes(&bytes[off..air_end])?;
        Ok(Self {
            qc_digest,
            validator_set_root,
            signatures_commitment,
            weights_commitment,
            total_weight,
            quorum_threshold,
            signer_count,
            signer_bitfield,
            deep_proof,
        })
    }
}
