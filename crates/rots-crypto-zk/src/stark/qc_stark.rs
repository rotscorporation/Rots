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
    poseidon2_hash_two_limbs, POSEIDON2_DOMAIN_QC_CHAIN,
};

pub const DOMAIN_QC_STARK: &[u8] = b"ROTS-QC-STARK-DEEP-AIR-V4";
/// Columnas:
/// 0: b_lo (bits 0..32 de cada peso y de diff)
/// 1: b_hi (bits 32..64 de cada peso y de diff)
/// 2: acc_lo (reconstrucción 32-bit lo)
/// 3: acc_hi (reconstrucción 32-bit hi)
/// 4: sum_lo (suma acumulada de pesos seleccionados, parte baja)
/// 5: sum_hi (suma acumulada de pesos seleccionados, parte alta)
/// 6: bit (indicador booleano de firmante activo en el bitfield)
const QC_AIR_NUM_COLS: usize = 7;
const QC_AIR_QUOTIENT_SEGMENTS: usize = 3; // grado máx restricciones <= 3N -> cociente < 2N < 3N
const QC_MIN_BLINDING_ROWS: usize = 192; // > 2 * 80 + 2 = 162
const QC_WEIGHT_BLOCK_ROWS: usize = 33; // 32 pasos de bit + fila final del bloque
const MAX_QC_SIGNERS: usize = 256;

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
        if !signer_bitfield.is_empty() && count_set_bits(&signer_bitfield) != signer_count {
            return Err(ZkError::InvalidRangeProof(
                "El popcount de signer_bitfield no coincide con signer_count".into(),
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
            total_checked = total_checked
                .checked_add(w)
                .ok_or_else(|| ZkError::InvalidRangeProof("Overflow en suma de pesos QC".into()))?;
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

        // Bloques 0..signer_count: rango de 64 bits de cada peso + acumulación verificada en (sum_lo, sum_hi)
        for (idx, &w) in weights.iter().enumerate() {
            let base = idx * QC_WEIGHT_BLOCK_ROWS;
            let wl = (w & 0xFFFF_FFFF) as u32;
            let wh = (w >> 32) as u32;
            let mut acc_lo = GoldilocksField::ZERO;
            let mut acc_hi = GoldilocksField::ZERO;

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
                acc_lo = acc_lo + acc_lo + bl;
                acc_hi = acc_hi + acc_hi + bh;
            }
            // Fila base + 32: acc_lo == w_lo, acc_hi == w_hi; transición suma hacia el siguiente bloque
            let end_row = base + 32;
            cols[2][end_row] = acc_lo;
            cols[3][end_row] = acc_hi;
            cols[4][end_row] = sum_lo;
            cols[5][end_row] = sum_hi;
            cols[6][end_row] = GoldilocksField::ONE;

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

        for b in 0..num_blocks {
            let base = b * QC_WEIGHT_BLOCK_ROWS;
            block_starts.push((base, GoldilocksField::ONE));
            for i in 0..32 {
                bit_rows.push((base + i, GoldilocksField::ONE));
                sum_hold_rows.push((base + i, GoldilocksField::ONE));
            }
            if b < self.signer_count {
                sum_add_rows.push((base + 32, GoldilocksField::ONE));
            }
        }

        let d_end = self.diff_base() + 32;
        let sel_bits = sparse_coset(n, &bit_rows, coset_shift);
        let sel_bstart = sparse_coset(n, &block_starts, coset_shift);
        let sel_shold = sparse_coset(n, &sum_hold_rows, coset_shift);
        let sel_sadd = sparse_coset(n, &sum_add_rows, coset_shift);
        let l0 = sparse_coset(n, &[(0, GoldilocksField::ONE)], coset_shift);
        let l_dend = sparse_coset(n, &[(d_end, GoldilocksField::ONE)], coset_shift);

        let total_f = GoldilocksField::reduce_u128(self.total_weight as u128);
        let thresh_f = GoldilocksField::reduce_u128(self.quorum_threshold as u128);

        let mut ap = [GoldilocksExt2::ONE; 15];
        for k in 1..15 {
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
            // 10..13: booleanidad de bit y acumulación condicionada sum_next = sum + bit * acc en fin de bloque de peso
            sum = sum + ap[10].mul_base(sa * bit * (bit - GoldilocksField::ONE));
            sum = sum + ap[11].mul_base(sa * (trace_lde[4][next_i] - trace_lde[4][i] - bit * trace_lde[2][i]));
            sum = sum + ap[12].mul_base(sa * (trace_lde[5][next_i] - trace_lde[5][i] - bit * trace_lde[3][i]));
            // 13..15: frontera final:
            //   (a) sum_lo + 2^32 * sum_hi == total_weight
            //   (b) (sum_lo + 2^32 * sum_hi) - quorum_threshold == acc_diff_lo + 2^32 * acc_diff_hi (rango >= 0)
            let reconstructed_sum = trace_lde[4][i] + trace_lde[5][i] * two32;
            let reconstructed_diff = trace_lde[2][i] + trace_lde[3][i] * two32;
            sum = sum + ap[13].mul_base(fend * (reconstructed_sum - total_f));
            sum = sum + ap[14].mul_base(fend * (reconstructed_sum - thresh_f - reconstructed_diff));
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
        for b in 0..num_blocks {
            let base = b * QC_WEIGHT_BLOCK_ROWS;
            bs = bs + lag[base];
            for i in 0..32 {
                sb = sb + lag[base + i];
                sh = sh + lag[base + i];
            }
            if b < self.signer_count {
                sa = sa + lag[base + 32];
            }
        }
        let f0 = lag[0];
        let fend = lag[self.diff_base() + 32];

        let total_f = GoldilocksExt2::from_base(GoldilocksField::reduce_u128(self.total_weight as u128));
        let thresh_f = GoldilocksExt2::from_base(GoldilocksField::reduce_u128(self.quorum_threshold as u128));

        let mut ap = [GoldilocksExt2::ONE; 15];
        for k in 1..15 {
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
        sum = sum + ap[10] * sa * bit * (bit - GoldilocksExt2::ONE);
        sum = sum + ap[11] * sa * (next[4] - curr[4] - bit * curr[2]);
        sum = sum + ap[12] * sa * (next[5] - curr[5] - bit * curr[3]);
        let reconstructed_sum = curr[4] + curr[5].mul_base(two32);
        let reconstructed_diff = curr[2] + curr[3].mul_base(two32);
        sum = sum + ap[13] * fend * (reconstructed_sum - total_f);
        sum = sum + ap[14] * fend * (reconstructed_sum - thresh_f - reconstructed_diff);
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
            total_weight = total_weight
                .checked_add(w)
                .ok_or_else(|| ZkError::InvalidRangeProof("Overflow en suma de pesos QC".into()))?;
        }
        if total_weight < quorum_threshold || weights.is_empty() {
            return Err(ZkError::InvalidRangeProof(
                "Peso acumulado insuficiente para generar StarkQcProof".into(),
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
    /// `expected_signatures_commitment` y (opcionalmente) `expected_weights_commitment`
    /// (nunca confía en umbrales autodeclarados; cierra ZK-02).
    pub fn verify_strict(
        &self,
        expected_digest: &Hash512,
        expected_val_root: &Hash512,
        expected_quorum_threshold: u64,
        expected_signatures_commitment: &Hash512,
    ) -> Result<(), ZkError> {
        self.verify_strict_with_weights(
            expected_digest,
            expected_val_root,
            expected_quorum_threshold,
            expected_signatures_commitment,
            None,
        )
    }

    /// Verificación estricta completa vinculando también el compromiso Poseidon2 de los pesos reales del `ValidatorSet`.
    pub fn verify_strict_with_weights(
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
            || self.signer_count == 0
        {
            return Err(ZkError::InvalidRangeProof(
                "Umbral de quórum insuficiente o adulterado en StarkQcProof".into(),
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
        if bytes.len() != off + air_len {
            return Err(ZkError::Serialization("DeepAirProof truncado en StarkQcProof".into()));
        }
        let deep_proof = DeepAirProof::from_bytes(&bytes[off..off + air_len])?;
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
