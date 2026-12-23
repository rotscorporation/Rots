//! Motor genérico Multi-Columna AIR + DEEP-ALI sobre Goldilocks ($\mathbb{F}_p$) y su extensión
//! cuadrática ($\mathbb{F}_{p^2}$) con blowup factor $8\times$, segmentación de cociente $Q_0..Q_{d-1}$
//! y verificación FRI única sobre coset disjunto $g \cdot D$.

use rand_core::{OsRng, RngCore};

use crate::error::ZkError;
use crate::stark::fri_ext2::{
    build_merkle_from_hashes, fri_ext2_derive_query_indices, fri_ext2_prove_from_layer0,
    fri_ext2_verify_with_layer0, hash_quotient_row, hash_trace_row, merkle_siblings,
    parallel_threads, verify_merkle_leaf_hash, FriExt2LayerStep, FriExt2Proof, StarkDigest,
    StarkTranscript,
};
use crate::stark::goldilocks::{
    batch_inv_ext2, eval_base_poly_at_ext2, eval_ext2_poly_at_ext2, evaluate_coset_base,
    evaluate_coset_ext2, interpolate_coset_ext2, interpolate_domain, GoldilocksExt2,
    GoldilocksField, GOLDILOCKS_GENERATOR, GOLDILOCKS_MODULUS,
};

/// Factor de expansión Reed-Solomon ($B = 8 \implies \rho = 1/8$), suficiente para restricciones
/// de grado hasta $8N - 8$ (S-box $x^7$ de Poseidon2 multiplicada por selectores de grado $< N$).
pub const DEEP_AIR_BLOWUP: usize = 8;

/// Número de consultas FRI en $\mathbb{F}_{p^2}$ con tasa $\rho = 1/8$:
/// 60 consultas (90 bits demostrables bajo cota de Johnson + 20 bits PoW grinding = 110 bits demostrables;
/// 200 bits conjeturados). Reduce ~25% el tamaño de todas las pruebas STARK para redes Tor/I2P.
pub const DEEP_AIR_NUM_QUERIES: usize = 60;

/// Límite máximo de columnas/segmentos/consultas aceptado en deserialización (defensa DoS).
const MAX_AIR_COLS: usize = 128;
const MAX_QUOTIENT_SEGMENTS: usize = 16;
const MAX_AIR_QUERIES: usize = 128;

fn random_ext2_os() -> GoldilocksExt2 {
    let next_f = || loop {
        let v = OsRng.next_u64();
        if v < GOLDILOCKS_MODULUS {
            return GoldilocksField(v);
        }
    };
    GoldilocksExt2::new(next_f(), next_f())
}

/// Interfaz de un circuito AIR multi-columna verificable mediante DEEP-ALI.
pub trait DeepAirCircuit {
    /// Etiqueta de dominio del circuito para el transcript Fiat-Shamir.
    fn domain_tag(&self) -> &'static [u8];

    /// Número de columnas de la traza $W$.
    fn num_cols(&self) -> usize;

    /// Longitud de la traza $N$ (potencia de 2).
    fn trace_len(&self) -> usize;

    /// Número de segmentos del polinomio cociente $Q_0, \dots, Q_{d-1}$ (grado $< d \cdot N$).
    fn num_quotient_segments(&self) -> usize;

    /// Absorbe todas las entradas públicas del circuito en el transcript antes del primer desafío.
    fn absorb_public_inputs(&self, transcript: &mut StarkTranscript);

    /// Evalúa la combinación lineal de restricciones $C(x) = \sum_m \alpha^m C_m(x)$ en todos
    /// los puntos del coset LDE $g \cdot D$ (tamaño `trace_len * DEEP_AIR_BLOWUP`).
    ///
    /// `trace_lde[col][i]` es $T_{\text{col}}(g \omega_D^i)$ y el siguiente paso en $H$ es
    /// `trace_lde[col][(i + DEEP_AIR_BLOWUP) % lde_len]`.
    fn eval_constraints_on_coset(
        &self,
        trace_lde: &[Vec<GoldilocksField>],
        alpha: GoldilocksExt2,
        coset_shift: GoldilocksField,
    ) -> Vec<GoldilocksExt2>;

    /// Evalúa algebraicamente la combinación de restricciones $\sum_m \alpha^m C_m(z)$ en el
    /// punto Out-of-Domain $z \in \mathbb{F}_{p^2} \setminus (H \cup g \cdot D)$ usando
    /// `curr[k] = T_k(z)` y `next[k] = T_k(\omega_H z)`.
    fn eval_constraints_at_ood(
        &self,
        z: GoldilocksExt2,
        curr: &[GoldilocksExt2],
        next: &[GoldilocksExt2],
        alpha: GoldilocksExt2,
    ) -> GoldilocksExt2;
}

/// Apertura autenticada de traza y cociente para un par de puntos opuestos $(x, -x)$ en $g \cdot D$.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeepQueryOpening {
    pub trace_pos: Vec<GoldilocksField>,
    pub trace_neg: Vec<GoldilocksField>,
    pub trace_proof_pos: Vec<StarkDigest>,
    pub trace_proof_neg: Vec<StarkDigest>,
    pub quot_pos: Vec<GoldilocksExt2>,
    pub quot_neg: Vec<GoldilocksExt2>,
    pub quot_proof_pos: Vec<StarkDigest>,
    pub quot_proof_neg: Vec<StarkDigest>,
}

/// Prueba STARK multi-columna completa con DEEP-ALI y FRI único sobre $\mathbb{F}_{p^2}$.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeepAirProof {
    pub trace_len: usize,
    pub num_cols: usize,
    pub num_quotient_segments: usize,
    pub trace_root: StarkDigest,
    pub quotient_root: StarkDigest,
    pub ood_trace_curr: Vec<GoldilocksExt2>,
    pub ood_trace_next: Vec<GoldilocksExt2>,
    pub ood_quotients: Vec<GoldilocksExt2>,
    /// Evaluación OOD $M(z)$ del polinomio de enmascaramiento Zero-Knowledge de composición DEEP (ZK-04).
    pub ood_mask: GoldilocksExt2,
    pub openings: Vec<DeepQueryOpening>,
    pub fri_proof: FriExt2Proof,
}

/// Genera una prueba STARK DEEP-ALI multi-columna para el circuito dado y su tabla de traza
/// `trace_cols[col][row]` (dimensiones `num_cols × trace_len`).
pub fn prove_deep_air<C: DeepAirCircuit>(
    circuit: &C,
    trace_cols: &[Vec<GoldilocksField>],
) -> Result<DeepAirProof, ZkError> {
    let num_cols = circuit.num_cols();
    let trace_len = circuit.trace_len();
    let num_segments = circuit.num_quotient_segments();

    if !trace_len.is_power_of_two() || trace_len < 32 {
        return Err(ZkError::InvalidRangeProof(
            "Longitud de traza DEEP-AIR inválida".into(),
        ));
    }
    if trace_cols.len() != num_cols || trace_cols.iter().any(|c| c.len() != trace_len) {
        return Err(ZkError::InvalidRangeProof(
            "Dimensiones de traza inconsistentes con el circuito AIR".into(),
        ));
    }
    if num_segments == 0 || num_segments >= DEEP_AIR_BLOWUP {
        return Err(ZkError::InvalidRangeProof(
            "Número de segmentos de cociente excede blowup factor".into(),
        ));
    }

    let lde_len = trace_len * DEEP_AIR_BLOWUP;
    let coset_shift = GoldilocksField::new(GOLDILOCKS_GENERATOR);
    let omega_h = GoldilocksField::primitive_root_of_unity(trace_len);
    let omega_d = GoldilocksField::primitive_root_of_unity(lde_len);

    let threads = parallel_threads();

    // 1. Interpolar cada columna T_k sobre H y evaluar sobre el coset disjunto g * D (en paralelo)
    // AUD9-M04 / AUD12-B07: Envolver `trace_coeffs` y `trace_lde` en `ZeroizingTraceMatrix` (RAII)
    // desde su creación para limpiar testigos secretos incluso ante pánicos en hilos trabajadores
    // o retornos tempranos por error.
    let mut trace_coeffs = crate::stark::goldilocks::ZeroizingTraceMatrix(vec![Vec::new(); num_cols]);
    let mut trace_lde = crate::stark::goldilocks::ZeroizingTraceMatrix(vec![Vec::new(); num_cols]);
    #[cfg(not(target_arch = "wasm32"))]
    if threads > 1 && num_cols >= 2 && trace_len >= 256 {
        let chunk = num_cols.div_ceil(threads);
        std::thread::scope(|s| {
            for (t_idx, (coeffs_chunk, lde_chunk)) in trace_coeffs
                .0
                .chunks_mut(chunk)
                .zip(trace_lde.0.chunks_mut(chunk))
                .enumerate()
            {
                let start = t_idx * chunk;
                let cols_slice = &trace_cols[start..start + coeffs_chunk.len()];
                s.spawn(move || {
                    for ((dst_c, dst_l), col) in coeffs_chunk
                        .iter_mut()
                        .zip(lde_chunk.iter_mut())
                        .zip(cols_slice.iter())
                    {
                        let coeffs = interpolate_domain(col);
                        let lde = evaluate_coset_base(&coeffs, lde_len, coset_shift);
                        *dst_c = coeffs;
                        *dst_l = lde;
                    }
                });
            }
        });
    } else {
        for ((dst_c, dst_l), col) in trace_coeffs
            .0
            .iter_mut()
            .zip(trace_lde.0.iter_mut())
            .zip(trace_cols.iter())
        {
            let coeffs = interpolate_domain(col);
            let lde = evaluate_coset_base(&coeffs, lde_len, coset_shift);
            *dst_c = coeffs;
            *dst_l = lde;
        }
    }

    #[cfg(target_arch = "wasm32")]
    {
        let _ = threads;
        for ((dst_c, dst_l), col) in trace_coeffs
            .0
            .iter_mut()
            .zip(trace_lde.0.iter_mut())
            .zip(trace_cols.iter())
        {
            let coeffs = interpolate_domain(col);
            let lde = evaluate_coset_base(&coeffs, lde_len, coset_shift);
            *dst_c = coeffs;
            *dst_l = lde;
        }
    }

    // 2. Comprometer las filas de la traza en un único árbol Merkle BLAKE3-256 (en paralelo)
    #[cfg(not(target_arch = "wasm32"))]
    let trace_leaves: Vec<StarkDigest> = if threads > 1 && lde_len >= 2048 {
        let chunk = lde_len.div_ceil(threads);
        let mut out = vec![[0u8; 32]; lde_len];
        let lde_ref = &trace_lde;
        std::thread::scope(|s| {
            for (t_idx, dst_chunk) in out.chunks_mut(chunk).enumerate() {
                let start = t_idx * chunk;
                s.spawn(move || {
                    let mut row_buf = zeroize::Zeroizing::new(vec![GoldilocksField::ZERO; num_cols]);
                    for (local_i, dst) in dst_chunk.iter_mut().enumerate() {
                        let i = start + local_i;
                        for c in 0..num_cols {
                            row_buf[c] = lde_ref[c][i];
                        }
                        *dst = hash_trace_row(&row_buf);
                    }
                });
            }
        });
        out
    } else {
        let mut out = Vec::with_capacity(lde_len);
        let mut row_buf = zeroize::Zeroizing::new(vec![GoldilocksField::ZERO; num_cols]);
        for i in 0..lde_len {
            for c in 0..num_cols {
                row_buf[c] = trace_lde[c][i];
            }
            out.push(hash_trace_row(&row_buf));
        }
        out
    };

    #[cfg(target_arch = "wasm32")]
    let trace_leaves: Vec<StarkDigest> = {
        let mut out = Vec::with_capacity(lde_len);
        let mut row_buf = zeroize::Zeroizing::new(vec![GoldilocksField::ZERO; num_cols]);
        for i in 0..lde_len {
            for c in 0..num_cols {
                row_buf[c] = trace_lde[c][i];
            }
            out.push(hash_trace_row(&row_buf));
        }
        out
    };

    let trace_tree = build_merkle_from_hashes(trace_leaves)?;
    let trace_root = trace_tree.root();

    // 3. Inicializar transcript Fiat-Shamir absorbiendo entradas públicas y trace_root
    let mut transcript = StarkTranscript::new(circuit.domain_tag());
    transcript.absorb_u64(b"trace_len", trace_len as u64);
    transcript.absorb_u64(b"num_cols", num_cols as u64);
    transcript.absorb_u64(b"num_segments", num_segments as u64);
    circuit.absorb_public_inputs(&mut transcript);
    transcript.absorb_digest(b"trace_root", &trace_root);

    // 4. Derivar desafío alpha en F_{p^2} y calcular el cociente Q(X) = C(X) / Z_H(X)
    let alpha = transcript.challenge_ext2();
    let c_coset = zeroize::Zeroizing::new(circuit.eval_constraints_on_coset(
        &trace_lde,
        alpha,
        coset_shift,
    ));
    if c_coset.len() != lde_len {
        return Err(ZkError::InvalidRangeProof(
            "Evaluación de restricciones con longitud incorrecta".into(),
        ));
    }

    // Precomputar los DEEP_AIR_BLOWUP valores distintos de (x^N - 1)^{-1} en el coset g * D:
    // (g * omega_d^i)^N = g^N * (omega_d^N)^i = g^N * omega_B^(i mod B)
    let g_pow_n = coset_shift.pow(trace_len as u64);
    let omega_b = omega_d.pow(trace_len as u64);
    let mut zh_inv_table = [GoldilocksField::ZERO; DEEP_AIR_BLOWUP];
    let mut cur_w = GoldilocksField::ONE;
    for slot in &mut zh_inv_table {
        let zh = g_pow_n * cur_w - GoldilocksField::ONE;
        *slot = zh.inv();
        cur_w = cur_w * omega_b;
    }

    let mut q_coset = zeroize::Zeroizing::new(Vec::with_capacity(lde_len));
    for (i, &c_val) in c_coset.iter().enumerate() {
        q_coset.push(c_val.mul_base(zh_inv_table[i % DEEP_AIR_BLOWUP]));
    }

    // Interpolar Q(X) sobre el coset g * D y verificar división exacta (sin resto de grado >= d*N)
    let q_coeffs = zeroize::Zeroizing::new(interpolate_coset_ext2(&q_coset, coset_shift));
    let max_q_len = num_segments * trace_len;
    for &high_coeff in &q_coeffs[max_q_len..] {
        if !high_coeff.is_zero() {
            return Err(ZkError::InvalidRangeProof(
                "Las restricciones AIR no se anulan en H (el cociente Q(X) tiene grado excesivo)"
                    .into(),
            ));
        }
    }

    // Segmentar Q(X) = sum_{j=0}^{d-1} X^{j*N} Q_j(X) y evaluar cada Q_j sobre g * D (en paralelo),
    // más un polinomio aleatorio M(X) de grado < N sobre F_{p^2} para enmascaramiento ZK de DEEP/FRI (ZK-04)
    let mut q_seg_coeffs = crate::stark::goldilocks::ZeroizingExt2Matrix(
        (0..num_segments)
            .map(|j| q_coeffs[j * trace_len..(j + 1) * trace_len].to_vec())
            .collect(),
    );
    let mask_coeffs: zeroize::Zeroizing<Vec<GoldilocksExt2>> =
        zeroize::Zeroizing::new((0..trace_len).map(|_| random_ext2_os()).collect());

    let total_quot_cols = num_segments + 1;
    let mut q_seg_lde =
        crate::stark::goldilocks::ZeroizingExt2Matrix(vec![Vec::new(); total_quot_cols]);
    #[cfg(not(target_arch = "wasm32"))]
    if threads > 1 && trace_len >= 256 {
        let mut all_polys: Vec<&[GoldilocksExt2]> =
            q_seg_coeffs.iter().map(|v| v.as_slice()).collect();
        all_polys.push(&mask_coeffs);
        let chunk = total_quot_cols.div_ceil(threads);
        std::thread::scope(|s| {
            for (t_idx, dst_chunk) in q_seg_lde.0.chunks_mut(chunk).enumerate() {
                let start = t_idx * chunk;
                let poly_slice = &all_polys[start..start + dst_chunk.len()];
                s.spawn(move || {
                    for (dst, poly) in dst_chunk.iter_mut().zip(poly_slice.iter()) {
                        *dst = evaluate_coset_ext2(poly, lde_len, coset_shift);
                    }
                });
            }
        });
    } else {
        for (dst, seg) in q_seg_lde.0.iter_mut().zip(q_seg_coeffs.iter()) {
            *dst = evaluate_coset_ext2(seg, lde_len, coset_shift);
        }
        q_seg_lde.0[num_segments] = evaluate_coset_ext2(&mask_coeffs, lde_len, coset_shift);
    }

    #[cfg(target_arch = "wasm32")]
    {
        for (dst, seg) in q_seg_lde.0.iter_mut().zip(q_seg_coeffs.iter()) {
            *dst = evaluate_coset_ext2(seg, lde_len, coset_shift);
        }
        q_seg_lde.0[num_segments] = evaluate_coset_ext2(&mask_coeffs, lde_len, coset_shift);
    }

    // Comprometer las filas de segmentos del cociente + polinomio de enmascaramiento en Merkle BLAKE3-256 (en paralelo)
    #[cfg(not(target_arch = "wasm32"))]
    let quot_leaves: Vec<StarkDigest> = if threads > 1 && lde_len >= 2048 {
        let chunk = lde_len.div_ceil(threads);
        let mut out = vec![[0u8; 32]; lde_len];
        let q_ref = &q_seg_lde;
        std::thread::scope(|s| {
            for (t_idx, dst_chunk) in out.chunks_mut(chunk).enumerate() {
                let start = t_idx * chunk;
                s.spawn(move || {
                    let mut q_row_buf = zeroize::Zeroizing::new(vec![GoldilocksExt2::ZERO; total_quot_cols]);
                    for (local_i, dst) in dst_chunk.iter_mut().enumerate() {
                        let i = start + local_i;
                        for j in 0..total_quot_cols {
                            q_row_buf[j] = q_ref[j][i];
                        }
                        *dst = hash_quotient_row(&q_row_buf);
                    }
                });
            }
        });
        out
    } else {
        let mut out = Vec::with_capacity(lde_len);
        let mut q_row_buf = zeroize::Zeroizing::new(vec![GoldilocksExt2::ZERO; total_quot_cols]);
        for i in 0..lde_len {
            for j in 0..total_quot_cols {
                q_row_buf[j] = q_seg_lde[j][i];
            }
            out.push(hash_quotient_row(&q_row_buf));
        }
        out
    };

    #[cfg(target_arch = "wasm32")]
    let quot_leaves: Vec<StarkDigest> = {
        let mut out = Vec::with_capacity(lde_len);
        let mut q_row_buf = zeroize::Zeroizing::new(vec![GoldilocksExt2::ZERO; total_quot_cols]);
        for i in 0..lde_len {
            for j in 0..total_quot_cols {
                q_row_buf[j] = q_seg_lde[j][i];
            }
            out.push(hash_quotient_row(&q_row_buf));
        }
        out
    };

    let quotient_tree = build_merkle_from_hashes(quot_leaves)?;
    let quotient_root = quotient_tree.root();
    transcript.absorb_digest(b"quotient_root", &quotient_root);
    let _ = &mut q_seg_coeffs;

    // 5. Muestreo Out-of-Domain z \in F_{p^2} \ (H U g*D)
    let z = transcript.challenge_ood_point(trace_len, lde_len, coset_shift);
    let wz = z.mul_base(omega_h);

    let mut ood_trace_curr = Vec::with_capacity(num_cols);
    let mut ood_trace_next = Vec::with_capacity(num_cols);
    for coeffs in trace_coeffs.iter() {
        ood_trace_curr.push(eval_base_poly_at_ext2(coeffs, z));
        ood_trace_next.push(eval_base_poly_at_ext2(coeffs, wz));
    }
    let mut ood_quotients = Vec::with_capacity(num_segments);
    for seg in q_seg_coeffs.iter() {
        ood_quotients.push(eval_ext2_poly_at_ext2(seg, z));
    }
    let ood_mask = eval_ext2_poly_at_ext2(&mask_coeffs, z);

    // Absorber evaluaciones OOD en el transcript
    for &v in &ood_trace_curr {
        transcript.absorb_ext2(b"ood_curr", v);
    }
    for &v in &ood_trace_next {
        transcript.absorb_ext2(b"ood_next", v);
    }
    for &v in &ood_quotients {
        transcript.absorb_ext2(b"ood_quot", v);
    }
    transcript.absorb_ext2(b"ood_mask", ood_mask);

    // Auto-verificación OOD en el prover (detecta inmediatamente cualquier desajuste de circuito)
    let lhs_ood = circuit.eval_constraints_at_ood(z, &ood_trace_curr, &ood_trace_next, alpha);
    let z_pow_n = z.pow(trace_len as u64);
    let zh_at_z = z_pow_n - GoldilocksExt2::ONE;
    let mut q_at_z = GoldilocksExt2::ZERO;
    let mut z_block = GoldilocksExt2::ONE;
    for &qj in &ood_quotients {
        q_at_z = q_at_z + qj * z_block;
        z_block = z_block * z_pow_n;
    }
    if lhs_ood != zh_at_z * q_at_z {
        return Err(ZkError::InvalidRangeProof(
            "Identidad algebraica OOD DEEP-ALI fallida en el prover".into(),
        ));
    }

    // 6. Construir el polinomio de composición DEEP enmascarado en todos los puntos de g * D
    // usando inversión por lotes de Montgomery (batch_inv_ext2) en paralelo (elimina 2*lde_len inversiones).
    let gamma = transcript.challenge_ext2();
    let total_deep_terms = 2 * num_cols + total_quot_cols;
    let mut gamma_pows = Vec::with_capacity(total_deep_terms);
    let mut g_acc = GoldilocksExt2::ONE;
    for _ in 0..total_deep_terms {
        gamma_pows.push(g_acc);
        g_acc = g_acc * gamma;
    }

    let compute_deep_chunk = |start: usize, dst: &mut [GoldilocksExt2]| -> Result<(), ZkError> {
        let len = dst.len();
        let mut d_xz = Vec::with_capacity(len);
        let mut d_xwz = Vec::with_capacity(len);
        let mut x_base = coset_shift * omega_d.pow(start as u64);
        for _ in 0..len {
            let x = GoldilocksExt2::from_base(x_base);
            d_xz.push(x - z);
            d_xwz.push(x - wz);
            x_base = x_base * omega_d;
        }
        let inv_xz = batch_inv_ext2(&d_xz)
            .ok_or_else(|| ZkError::InvalidRangeProof("Denominador nulo x-z en DEEP".into()))?;
        let inv_xwz = batch_inv_ext2(&d_xwz)
            .ok_or_else(|| ZkError::InvalidRangeProof("Denominador nulo x-wz en DEEP".into()))?;

        for local_i in 0..len {
            let i = start + local_i;
            let mut num_z = GoldilocksExt2::ZERO;
            let mut num_wz = GoldilocksExt2::ZERO;

            for k in 0..num_cols {
                let tk = GoldilocksExt2::from_base(trace_lde[k][i]);
                num_z = num_z + gamma_pows[k] * (tk - ood_trace_curr[k]);
                num_wz = num_wz + gamma_pows[num_cols + k] * (tk - ood_trace_next[k]);
            }
            for j in 0..num_segments {
                let qj = q_seg_lde[j][i];
                num_z = num_z + gamma_pows[2 * num_cols + j] * (qj - ood_quotients[j]);
            }
            let mj = q_seg_lde[num_segments][i];
            num_z = num_z + gamma_pows[2 * num_cols + num_segments] * (mj - ood_mask);

            dst[local_i] = num_z * inv_xz[local_i] + num_wz * inv_xwz[local_i];
        }
        Ok(())
    };

    let mut deep_evals = vec![GoldilocksExt2::ZERO; lde_len];
    #[cfg(not(target_arch = "wasm32"))]
    if threads > 1 && lde_len >= 2048 {
        let chunk = lde_len.div_ceil(threads);
        let mut err_slot: Option<ZkError> = None;
        let results: Vec<Result<(), ZkError>> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (t_idx, dst_chunk) in deep_evals.chunks_mut(chunk).enumerate() {
                let start = t_idx * chunk;
                let f = &compute_deep_chunk;
                handles.push(s.spawn(move || f(start, dst_chunk)));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("Hilo DEEP panic"))
                .collect()
        });
        for r in results {
            if let Err(e) = r {
                err_slot = Some(e);
                break;
            }
        }
        if let Some(e) = err_slot {
            return Err(e);
        }
    } else {
        compute_deep_chunk(0, &mut deep_evals)?;
    }
    #[cfg(target_arch = "wasm32")]
    {
        compute_deep_chunk(0, &mut deep_evals)?;
    }

    // 7. Ejecutar FRI único en F_{p^2} y construir aperturas de traza y cociente para las consultas
    let (fri_proof, query_indices) = fri_ext2_prove_from_layer0(
        deep_evals,
        DEEP_AIR_BLOWUP,
        coset_shift,
        DEEP_AIR_NUM_QUERIES,
        &mut transcript,
    )?;

    let half = lde_len / 2;
    let mut openings = Vec::with_capacity(query_indices.len());
    for idx in query_indices {
        let mut trace_pos = Vec::with_capacity(num_cols);
        let mut trace_neg = Vec::with_capacity(num_cols);
        for k in 0..num_cols {
            trace_pos.push(trace_lde[k][idx]);
            trace_neg.push(trace_lde[k][idx + half]);
        }
        let mut quot_pos = Vec::with_capacity(total_quot_cols);
        let mut quot_neg = Vec::with_capacity(total_quot_cols);
        for j in 0..total_quot_cols {
            quot_pos.push(q_seg_lde[j][idx]);
            quot_neg.push(q_seg_lde[j][idx + half]);
        }
        openings.push(DeepQueryOpening {
            trace_pos,
            trace_neg,
            trace_proof_pos: merkle_siblings(&trace_tree, idx),
            trace_proof_neg: merkle_siblings(&trace_tree, idx + half),
            quot_pos,
            quot_neg,
            quot_proof_pos: merkle_siblings(&quotient_tree, idx),
            quot_proof_neg: merkle_siblings(&quotient_tree, idx + half),
        });
    }

    Ok(DeepAirProof {
        trace_len,
        num_cols,
        num_quotient_segments: num_segments,
        trace_root,
        quotient_root,
        ood_trace_curr,
        ood_trace_next,
        ood_quotients,
        ood_mask,
        openings,
        fri_proof,
    })
}

/// Verifica una prueba STARK multi-columna DEEP-ALI y su prueba FRI única en $\mathbb{F}_{p^2}$.
pub fn verify_deep_air<C: DeepAirCircuit>(
    circuit: &C,
    proof: &DeepAirProof,
) -> Result<(), ZkError> {
    let num_cols = circuit.num_cols();
    let trace_len = circuit.trace_len();
    let num_segments = circuit.num_quotient_segments();

    if !trace_len.is_power_of_two() || trace_len < 32 {
        return Err(ZkError::InvalidRangeProof(
            "Longitud de traza DEEP-AIR inválida".into(),
        ));
    }
    if proof.trace_len != trace_len
        || proof.num_cols != num_cols
        || proof.num_quotient_segments != num_segments
    {
        return Err(ZkError::InvalidRangeProof(
            "Dimensiones de DeepAirProof no coinciden con el circuito".into(),
        ));
    }
    if proof.ood_trace_curr.len() != num_cols
        || proof.ood_trace_next.len() != num_cols
        || proof.ood_quotients.len() != num_segments
    {
        return Err(ZkError::InvalidRangeProof(
            "Evaluaciones OOD incompletas en DeepAirProof".into(),
        ));
    }
    if proof.openings.len() != DEEP_AIR_NUM_QUERIES {
        return Err(ZkError::InvalidRangeProof(
            "Cantidad de aperturas DEEP-AIR inválida".into(),
        ));
    }

    let lde_len = trace_len * DEEP_AIR_BLOWUP;
    let coset_shift = GoldilocksField::new(GOLDILOCKS_GENERATOR);
    let omega_h = GoldilocksField::primitive_root_of_unity(trace_len);
    let omega_d = GoldilocksField::primitive_root_of_unity(lde_len);

    // 1. Reconstruir transcript Fiat-Shamir con entradas públicas y compromisos
    let mut transcript = StarkTranscript::new(circuit.domain_tag());
    transcript.absorb_u64(b"trace_len", trace_len as u64);
    transcript.absorb_u64(b"num_cols", num_cols as u64);
    transcript.absorb_u64(b"num_segments", num_segments as u64);
    circuit.absorb_public_inputs(&mut transcript);
    transcript.absorb_digest(b"trace_root", &proof.trace_root);

    let alpha = transcript.challenge_ext2();
    transcript.absorb_digest(b"quotient_root", &proof.quotient_root);

    let z = transcript.challenge_ood_point(trace_len, lde_len, coset_shift);
    let wz = z.mul_base(omega_h);

    for &v in &proof.ood_trace_curr {
        transcript.absorb_ext2(b"ood_curr", v);
    }
    for &v in &proof.ood_trace_next {
        transcript.absorb_ext2(b"ood_next", v);
    }
    for &v in &proof.ood_quotients {
        transcript.absorb_ext2(b"ood_quot", v);
    }
    transcript.absorb_ext2(b"ood_mask", proof.ood_mask);

    // 2. Verificación algebraica OOD: sum_m alpha^m C_m(z) == Z_H(z) * sum_j z^{j*N} Q_j(z)
    let lhs_ood =
        circuit.eval_constraints_at_ood(z, &proof.ood_trace_curr, &proof.ood_trace_next, alpha);
    let z_pow_n = z.pow(trace_len as u64);
    let zh_at_z = z_pow_n - GoldilocksExt2::ONE;
    let mut q_at_z = GoldilocksExt2::ZERO;
    let mut z_block = GoldilocksExt2::ONE;
    for &qj in &proof.ood_quotients {
        q_at_z = q_at_z + qj * z_block;
        z_block = z_block * z_pow_n;
    }
    if lhs_ood != zh_at_z * q_at_z {
        return Err(ZkError::InvalidRangeProof(
            "Identidad algebraica OOD DEEP-ALI fallida".into(),
        ));
    }

    // 3. Derivar gamma e índices de consulta FRI para verificar las aperturas de capa 0
    let total_quot_cols = num_segments + 1;
    let gamma = transcript.challenge_ext2();
    let total_deep_terms = 2 * num_cols + total_quot_cols;
    let mut gamma_pows = Vec::with_capacity(total_deep_terms);
    let mut g_acc = GoldilocksExt2::ONE;
    for _ in 0..total_deep_terms {
        gamma_pows.push(g_acc);
        g_acc = g_acc * gamma;
    }

    let query_indices = fri_ext2_derive_query_indices(
        &proof.fri_proof,
        lde_len,
        DEEP_AIR_BLOWUP,
        DEEP_AIR_NUM_QUERIES,
        &transcript,
    )?;

    let half = lde_len / 2;
    let mut layer0_pairs = Vec::with_capacity(DEEP_AIR_NUM_QUERIES);

    for (q_idx, opening) in proof.openings.iter().enumerate() {
        if opening.trace_pos.len() != num_cols
            || opening.trace_neg.len() != num_cols
            || opening.quot_pos.len() != total_quot_cols
            || opening.quot_neg.len() != total_quot_cols
        {
            return Err(ZkError::InvalidRangeProof(
                "Dimensiones de apertura DEEP-AIR inválidas".into(),
            ));
        }

        let idx = query_indices[q_idx];
        // Verificar 4 caminos Merkle BLAKE3-512 en trace_root y quotient_root
        if !verify_merkle_leaf_hash(
            &proof.trace_root,
            lde_len,
            idx,
            &hash_trace_row(&opening.trace_pos),
            &opening.trace_proof_pos,
        ) || !verify_merkle_leaf_hash(
            &proof.trace_root,
            lde_len,
            idx + half,
            &hash_trace_row(&opening.trace_neg),
            &opening.trace_proof_neg,
        ) || !verify_merkle_leaf_hash(
            &proof.quotient_root,
            lde_len,
            idx,
            &hash_quotient_row(&opening.quot_pos),
            &opening.quot_proof_pos,
        ) || !verify_merkle_leaf_hash(
            &proof.quotient_root,
            lde_len,
            idx + half,
            &hash_quotient_row(&opening.quot_neg),
            &opening.quot_proof_neg,
        ) {
            return Err(ZkError::InvalidRangeProof(
                "Verificación Merkle de traza/cociente DEEP-AIR fallida".into(),
            ));
        }

        // Recalcular f_DEEP(x_pos) y f_DEEP(x_neg) directamente desde las filas autenticadas
        let x_pos_base = coset_shift * omega_d.pow(idx as u64);
        let x_neg_base = -x_pos_base;

        let f_pos = eval_deep_point(
            GoldilocksExt2::from_base(x_pos_base),
            z,
            wz,
            &opening.trace_pos,
            &opening.quot_pos,
            &proof.ood_trace_curr,
            &proof.ood_trace_next,
            &proof.ood_quotients,
            proof.ood_mask,
            &gamma_pows,
        )?;
        let f_neg = eval_deep_point(
            GoldilocksExt2::from_base(x_neg_base),
            z,
            wz,
            &opening.trace_neg,
            &opening.quot_neg,
            &proof.ood_trace_curr,
            &proof.ood_trace_next,
            &proof.ood_quotients,
            proof.ood_mask,
            &gamma_pows,
        )?;
        layer0_pairs.push((f_pos, f_neg));
    }

    // 4. Verificar FRI completo en F_{p^2} desde capa 0 hasta la constante final de grado 0
    fri_ext2_verify_with_layer0(
        &proof.fri_proof,
        lde_len,
        DEEP_AIR_BLOWUP,
        coset_shift,
        DEEP_AIR_NUM_QUERIES,
        &mut transcript,
        &layer0_pairs,
    )
}

#[allow(clippy::too_many_arguments)]
fn eval_deep_point(
    x: GoldilocksExt2,
    z: GoldilocksExt2,
    wz: GoldilocksExt2,
    trace_row: &[GoldilocksField],
    quot_row: &[GoldilocksExt2],
    ood_curr: &[GoldilocksExt2],
    ood_next: &[GoldilocksExt2],
    ood_quot: &[GoldilocksExt2],
    ood_mask: GoldilocksExt2,
    gamma_pows: &[GoldilocksExt2],
) -> Result<GoldilocksExt2, ZkError> {
    let num_cols = trace_row.len();
    let num_segments = ood_quot.len();
    let inv_xz = (x - z)
        .try_inv()
        .ok_or_else(|| ZkError::InvalidRangeProof("Denominador nulo x-z en verificador DEEP".into()))?;
    let inv_xwz = (x - wz)
        .try_inv()
        .ok_or_else(|| ZkError::InvalidRangeProof("Denominador nulo x-wz en verificador DEEP".into()))?;

    let mut num_z = GoldilocksExt2::ZERO;
    let mut num_wz = GoldilocksExt2::ZERO;
    for k in 0..num_cols {
        let tk = GoldilocksExt2::from_base(trace_row[k]);
        num_z = num_z + gamma_pows[k] * (tk - ood_curr[k]);
        num_wz = num_wz + gamma_pows[num_cols + k] * (tk - ood_next[k]);
    }
    for j in 0..num_segments {
        num_z = num_z + gamma_pows[2 * num_cols + j] * (quot_row[j] - ood_quot[j]);
    }
    num_z = num_z + gamma_pows[2 * num_cols + num_segments] * (quot_row[num_segments] - ood_mask);
    Ok(num_z * inv_xz + num_wz * inv_xwz)
}

// ---------------------------------------------------------------------------
// Serialización canónica segura (valida límites y canonicidad de Goldilocks)
// ---------------------------------------------------------------------------

impl DeepAirProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4096);
        buf.extend_from_slice(&(self.trace_len as u32).to_le_bytes());
        buf.extend_from_slice(&(self.num_cols as u32).to_le_bytes());
        buf.extend_from_slice(&(self.num_quotient_segments as u32).to_le_bytes());
        buf.extend_from_slice(&self.trace_root);
        buf.extend_from_slice(&self.quotient_root);

        write_ext2_vec(&mut buf, &self.ood_trace_curr);
        write_ext2_vec(&mut buf, &self.ood_trace_next);
        write_ext2_vec(&mut buf, &self.ood_quotients);
        buf.extend_from_slice(&self.ood_mask.to_le_bytes());

        buf.extend_from_slice(&(self.openings.len() as u32).to_le_bytes());
        for op in &self.openings {
            write_base_vec(&mut buf, &op.trace_pos);
            write_base_vec(&mut buf, &op.trace_neg);
            write_hash_vec(&mut buf, &op.trace_proof_pos);
            write_hash_vec(&mut buf, &op.trace_proof_neg);
            write_ext2_vec(&mut buf, &op.quot_pos);
            write_ext2_vec(&mut buf, &op.quot_neg);
            write_hash_vec(&mut buf, &op.quot_proof_pos);
            write_hash_vec(&mut buf, &op.quot_proof_neg);
        }

        write_hash_vec(&mut buf, &self.fri_proof.layer_roots);
        buf.extend_from_slice(&self.fri_proof.final_const.to_le_bytes());
        buf.extend_from_slice(&self.fri_proof.pow_nonce.to_le_bytes());
        buf.extend_from_slice(&(self.fri_proof.query_steps.len() as u32).to_le_bytes());
        for steps in &self.fri_proof.query_steps {
            buf.extend_from_slice(&(steps.len() as u32).to_le_bytes());
            for s in steps {
                buf.extend_from_slice(&(s.index as u32).to_le_bytes());
                buf.extend_from_slice(&s.val_pos.to_le_bytes());
                buf.extend_from_slice(&s.val_neg.to_le_bytes());
                write_hash_vec(&mut buf, &s.proof_pos);
                write_hash_vec(&mut buf, &s.proof_neg);
            }
        }
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        let mut off = 0usize;
        let trace_len = read_u32(bytes, &mut off)? as usize;
        let num_cols = read_u32(bytes, &mut off)? as usize;
        let num_quotient_segments = read_u32(bytes, &mut off)? as usize;

        if !trace_len.is_power_of_two()
            || trace_len < 32
            || num_cols == 0
            || num_cols > MAX_AIR_COLS
            || num_quotient_segments == 0
            || num_quotient_segments > MAX_QUOTIENT_SEGMENTS
        {
            return Err(ZkError::Serialization(
                "Cabecera de DeepAirProof fuera de límites".into(),
            ));
        }

        let trace_root = read_digest(bytes, &mut off)?;
        let quotient_root = read_digest(bytes, &mut off)?;

        let ood_trace_curr = read_ext2_vec(bytes, &mut off, MAX_AIR_COLS)?;
        let ood_trace_next = read_ext2_vec(bytes, &mut off, MAX_AIR_COLS)?;
        let ood_quotients = read_ext2_vec(bytes, &mut off, MAX_QUOTIENT_SEGMENTS)?;
        let ood_mask = read_ext2(bytes, &mut off)?;

        let num_openings = read_u32(bytes, &mut off)? as usize;
        if num_openings > MAX_AIR_QUERIES {
            return Err(ZkError::Serialization(
                "Demasiadas aperturas en DeepAirProof".into(),
            ));
        }
        let mut openings = Vec::with_capacity(num_openings);
        for _ in 0..num_openings {
            let trace_pos = read_base_vec(bytes, &mut off, MAX_AIR_COLS)?;
            let trace_neg = read_base_vec(bytes, &mut off, MAX_AIR_COLS)?;
            let trace_proof_pos = read_hash_vec(bytes, &mut off, 64)?;
            let trace_proof_neg = read_hash_vec(bytes, &mut off, 64)?;
            let quot_pos = read_ext2_vec(bytes, &mut off, MAX_QUOTIENT_SEGMENTS + 1)?;
            let quot_neg = read_ext2_vec(bytes, &mut off, MAX_QUOTIENT_SEGMENTS + 1)?;
            let quot_proof_pos = read_hash_vec(bytes, &mut off, 64)?;
            let quot_proof_neg = read_hash_vec(bytes, &mut off, 64)?;
            openings.push(DeepQueryOpening {
                trace_pos,
                trace_neg,
                trace_proof_pos,
                trace_proof_neg,
                quot_pos,
                quot_neg,
                quot_proof_pos,
                quot_proof_neg,
            });
        }

        let layer_roots = read_hash_vec(bytes, &mut off, 64)?;
        let final_const = read_ext2(bytes, &mut off)?;
        let pow_nonce = read_u64(bytes, &mut off)?;
        let num_q_steps = read_u32(bytes, &mut off)? as usize;
        if num_q_steps > MAX_AIR_QUERIES {
            return Err(ZkError::Serialization(
                "Demasiadas consultas FRI en DeepAirProof".into(),
            ));
        }
        let mut query_steps = Vec::with_capacity(num_q_steps);
        for _ in 0..num_q_steps {
            let step_count = read_u32(bytes, &mut off)? as usize;
            if step_count > 64 {
                return Err(ZkError::Serialization(
                    "Demasiadas capas FRI por consulta".into(),
                ));
            }
            let mut steps = Vec::with_capacity(step_count);
            for _ in 0..step_count {
                let index = read_u32(bytes, &mut off)? as usize;
                let val_pos = read_ext2(bytes, &mut off)?;
                let val_neg = read_ext2(bytes, &mut off)?;
                let proof_pos = read_hash_vec(bytes, &mut off, 64)?;
                let proof_neg = read_hash_vec(bytes, &mut off, 64)?;
                steps.push(FriExt2LayerStep {
                    index,
                    val_pos,
                    val_neg,
                    proof_pos,
                    proof_neg,
                });
            }
            query_steps.push(steps);
        }

        if off != bytes.len() {
            return Err(ZkError::Serialization(
                "Bytes residuales al final de DeepAirProof".into(),
            ));
        }

        Ok(Self {
            trace_len,
            num_cols,
            num_quotient_segments,
            trace_root,
            quotient_root,
            ood_trace_curr,
            ood_trace_next,
            ood_quotients,
            ood_mask,
            openings,
            fri_proof: FriExt2Proof {
                layer_roots,
                final_const,
                pow_nonce,
                query_steps,
            },
        })
    }
}

fn write_base_vec(buf: &mut Vec<u8>, items: &[GoldilocksField]) {
    buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for v in items {
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

fn write_ext2_vec(buf: &mut Vec<u8>, items: &[GoldilocksExt2]) {
    buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for v in items {
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

fn write_hash_vec(buf: &mut Vec<u8>, items: &[StarkDigest]) {
    buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for h in items {
        buf.extend_from_slice(h);
    }
}

fn read_u32(bytes: &[u8], off: &mut usize) -> Result<u32, ZkError> {
    if bytes.len() < *off + 4 {
        return Err(ZkError::Serialization("DeepAirProof truncado (u32)".into()));
    }
    let v = u32::from_le_bytes(bytes[*off..*off + 4].try_into().unwrap());
    *off += 4;
    Ok(v)
}

fn read_u64(bytes: &[u8], off: &mut usize) -> Result<u64, ZkError> {
    if bytes.len() < *off + 8 {
        return Err(ZkError::Serialization("DeepAirProof truncado (u64)".into()));
    }
    let v = u64::from_le_bytes(bytes[*off..*off + 8].try_into().unwrap());
    *off += 8;
    Ok(v)
}

fn read_digest(bytes: &[u8], off: &mut usize) -> Result<StarkDigest, ZkError> {
    if bytes.len() < *off + 32 {
        return Err(ZkError::Serialization(
            "DeepAirProof truncado (StarkDigest 32B)".into(),
        ));
    }
    let mut h = [0u8; 32];
    h.copy_from_slice(&bytes[*off..*off + 32]);
    *off += 32;
    Ok(h)
}

fn read_ext2(bytes: &[u8], off: &mut usize) -> Result<GoldilocksExt2, ZkError> {
    if bytes.len() < *off + 16 {
        return Err(ZkError::Serialization(
            "DeepAirProof truncado (GoldilocksExt2)".into(),
        ));
    }
    let v = GoldilocksExt2::try_from_le_bytes(bytes[*off..*off + 16].try_into().unwrap())?;
    *off += 16;
    Ok(v)
}

fn read_base_vec(
    bytes: &[u8],
    off: &mut usize,
    max_len: usize,
) -> Result<Vec<GoldilocksField>, ZkError> {
    let n = read_u32(bytes, off)? as usize;
    if n > max_len || bytes.len() < *off + n * 8 {
        return Err(ZkError::Serialization(
            "Vector GoldilocksField inválido o truncado".into(),
        ));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let v = GoldilocksField::try_from_le_bytes(bytes[*off..*off + 8].try_into().unwrap())?;
        *off += 8;
        out.push(v);
    }
    Ok(out)
}

fn read_ext2_vec(
    bytes: &[u8],
    off: &mut usize,
    max_len: usize,
) -> Result<Vec<GoldilocksExt2>, ZkError> {
    let n = read_u32(bytes, off)? as usize;
    if n > max_len || bytes.len() < *off + n * 16 {
        return Err(ZkError::Serialization(
            "Vector GoldilocksExt2 inválido o truncado".into(),
        ));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(read_ext2(bytes, off)?);
    }
    Ok(out)
}

fn read_hash_vec(
    bytes: &[u8],
    off: &mut usize,
    max_len: usize,
) -> Result<Vec<StarkDigest>, ZkError> {
    let n = read_u32(bytes, off)? as usize;
    if n > max_len || bytes.len() < *off + n * 32 {
        return Err(ZkError::Serialization(
            "Vector StarkDigest inválido o truncado".into(),
        ));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(read_digest(bytes, off)?);
    }
    Ok(out)
}
