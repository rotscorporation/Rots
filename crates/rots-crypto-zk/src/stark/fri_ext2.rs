//! Protocolo FRI sobre la extensión cuadrática $\mathbb{F}_{p^2}$ (`GoldilocksExt2`),
//! transcript Fiat-Shamir determinista con BLAKE3-512 y árboles Merkle compactos de 32 bytes (BLAKE3-256).
//!
//! Opera exclusivamente sobre el coset desplazado $g \cdot D$ (disjunto de $H$) con tasa
//! $\rho = 1/8$ (blowup factor $8\times$) plegando hasta una constante final de grado 0.

#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rots_crypto_hash::{hash512_with_domain, Hash512};

use crate::error::ZkError;
use crate::stark::goldilocks::{GoldilocksExt2, GoldilocksField, GOLDILOCKS_MODULUS};

pub const DOMAIN_STARK_TRANSCRIPT: &[u8] = b"ROTS-DEEP-STARK-TRANSCRIPT-V2";
pub const DOMAIN_TRACE_ROW_LEAF: &[u8] = b"ROTS-DEEP-TRACE-ROW-V3";
pub const DOMAIN_QUOTIENT_ROW_LEAF: &[u8] = b"ROTS-DEEP-QUOTIENT-ROW-V3";
pub const DOMAIN_FRI_EXT2_LEAF: &[u8] = b"ROTS-DEEP-FRI-EXT2-LEAF-V3";
pub const DOMAIN_STARK_MERKLE_NODE: &[u8] = b"ROTS-DEEP-MERKLE-NODE-V3";
pub const DOMAIN_FRI_POW: &[u8] = b"ROTS-DEEP-FRI-POW-V1";

/// Digest compacto de 32 bytes (BLAKE3-256 = 128 bits de resistencia a colisiones post-cuánticas)
/// usado en los árboles Merkle de traza, cociente y capas FRI (reduce ~45% el tamaño de las pruebas).
pub type StarkDigest = [u8; 32];

/// Devuelve el número de hilos paralelos disponibles (1 en `wasm32`).
#[inline]
pub fn parallel_threads() -> usize {
    #[cfg(target_arch = "wasm32")]
    {
        1
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    }
}

/// Bits de Proof-of-Work (grinding) exigidos antes de muestrear los índices de consulta FRI (ZK-03 / Fase 4).
pub const FRI_POW_GRINDING_BITS: u32 = 20;

/// Transcript Fiat-Shamir de 512 bits sobre BLAKE3-512 con muestreo de desafíos en $\mathbb{F}_{p^2}$ (128 bits).
#[derive(Clone, Debug)]
pub struct StarkTranscript {
    state: Hash512,
    counter: u64,
}

impl StarkTranscript {
    pub fn new(domain_tag: &[u8]) -> Self {
        let state = hash512_with_domain(DOMAIN_STARK_TRANSCRIPT, domain_tag);
        Self { state, counter: 0 }
    }

    pub fn absorb_bytes(&mut self, label: &[u8], data: &[u8]) {
        let mut buf = Vec::with_capacity(64 + 4 + label.len() + 4 + data.len());
        buf.extend_from_slice(self.state.as_bytes());
        buf.extend_from_slice(&(label.len() as u32).to_le_bytes());
        buf.extend_from_slice(label);
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(data);
        self.state = hash512_with_domain(DOMAIN_STARK_TRANSCRIPT, &buf);
    }

    pub fn absorb_hash(&mut self, label: &[u8], h: &Hash512) {
        self.absorb_bytes(label, h.as_bytes());
    }

    pub fn absorb_digest(&mut self, label: &[u8], d: &StarkDigest) {
        self.absorb_bytes(label, d);
    }

    pub fn absorb_u64(&mut self, label: &[u8], val: u64) {
        self.absorb_bytes(label, &val.to_le_bytes());
    }

    pub fn absorb_field(&mut self, label: &[u8], val: GoldilocksField) {
        self.absorb_bytes(label, &val.to_le_bytes());
    }

    pub fn absorb_ext2(&mut self, label: &[u8], val: GoldilocksExt2) {
        self.absorb_bytes(label, &val.to_le_bytes());
    }

    fn squeeze_bytes(&mut self) -> [u8; 64] {
        let mut buf = [0u8; 72];
        buf[0..64].copy_from_slice(self.state.as_bytes());
        buf[64..72].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        self.state = hash512_with_domain(DOMAIN_STARK_TRANSCRIPT, &buf);
        *self.state.as_bytes()
    }

    /// Muestrea un desafío uniforme en $\mathbb{F}_{p^2}$ (128 bits de seguridad).
    pub fn challenge_ext2(&mut self) -> GoldilocksExt2 {
        let raw = self.squeeze_bytes();
        let w0 = u64::from_le_bytes(raw[0..8].try_into().unwrap()) % GOLDILOCKS_MODULUS;
        let w1 = u64::from_le_bytes(raw[8..16].try_into().unwrap()) % GOLDILOCKS_MODULUS;
        GoldilocksExt2::new(GoldilocksField(w0), GoldilocksField(w1))
    }

    /// Muestrea un punto Out-of-Domain $z \in \mathbb{F}_{p^2} \setminus (H \cup g \cdot D)$.
    pub fn challenge_ood_point(
        &mut self,
        trace_len: usize,
        lde_domain_size: usize,
        coset_shift: GoldilocksField,
    ) -> GoldilocksExt2 {
        let shift_inv = GoldilocksExt2::from_base(coset_shift.inv());
        loop {
            let z = self.challenge_ext2();
            if z.is_zero() {
                continue;
            }
            // Excluir z \in H (z^N == 1)
            if z.pow(trace_len as u64) == GoldilocksExt2::ONE {
                continue;
            }
            // Excluir z \in g * D ((z / g)^L == 1)
            let z_unshifted = z * shift_inv;
            if z_unshifted.pow(lde_domain_size as u64) == GoldilocksExt2::ONE {
                continue;
            }
            return z;
        }
    }

    /// Ejecuta Proof-of-Work (grinding) de `bits` bits de ceros iniciales sobre el estado actual
    /// del transcript (en paralelo sobre los núcleos disponibles) y absorbe el nonce ganador (cierra ZK-03).
    pub fn grind_pow(&mut self, bits: u32) -> u64 {
        if bits == 0 {
            self.absorb_u64(b"fri_pow_nonce", 0);
            return 0;
        }
        let state_bytes = *self.state.as_bytes();
        let threads = parallel_threads();

        #[cfg(not(target_arch = "wasm32"))]
        let winning_nonce = if threads > 1 && bits >= 12 {
            let found = AtomicBool::new(false);
            let winner = AtomicU64::new(0);
            let stride = threads as u64;
            std::thread::scope(|s| {
                for tid in 0..threads {
                    let found_ref = &found;
                    let winner_ref = &winner;
                    s.spawn(move || {
                        let mut buf = [0u8; 72];
                        buf[0..64].copy_from_slice(&state_bytes);
                        let mut nonce = tid as u64;
                        let mut check_counter = 0u32;
                        loop {
                            if check_counter & 0x3FF == 0 && found_ref.load(Ordering::Relaxed) {
                                return;
                            }
                            check_counter = check_counter.wrapping_add(1);
                            buf[64..72].copy_from_slice(&nonce.to_le_bytes());
                            let h = hash512_with_domain(DOMAIN_FRI_POW, &buf);
                            let head = u64::from_be_bytes(h.as_bytes()[0..8].try_into().unwrap());
                            if head.leading_zeros() >= bits {
                                if !found_ref.swap(true, Ordering::AcqRel) {
                                    winner_ref.store(nonce, Ordering::Release);
                                }
                                return;
                            }
                            nonce = nonce.wrapping_add(stride);
                        }
                    });
                }
            });
            winner.load(Ordering::Acquire)
        } else {
            let mut buf = [0u8; 72];
            buf[0..64].copy_from_slice(&state_bytes);
            let mut nonce = 0u64;
            loop {
                buf[64..72].copy_from_slice(&nonce.to_le_bytes());
                let h = hash512_with_domain(DOMAIN_FRI_POW, &buf);
                let head = u64::from_be_bytes(h.as_bytes()[0..8].try_into().unwrap());
                if head.leading_zeros() >= bits {
                    break nonce;
                }
                nonce = nonce.wrapping_add(1);
            }
        };

        #[cfg(target_arch = "wasm32")]
        let winning_nonce = {
            let _ = threads;
            let mut buf = [0u8; 72];
            buf[0..64].copy_from_slice(&state_bytes);
            let mut nonce = 0u64;
            loop {
                buf[64..72].copy_from_slice(&nonce.to_le_bytes());
                let h = hash512_with_domain(DOMAIN_FRI_POW, &buf);
                let head = u64::from_be_bytes(h.as_bytes()[0..8].try_into().unwrap());
                if head.leading_zeros() >= bits {
                    break nonce;
                }
                nonce = nonce.wrapping_add(1);
            }
        };

        self.absorb_u64(b"fri_pow_nonce", winning_nonce);
        winning_nonce
    }

    /// Verifica el Proof-of-Work (grinding) de `bits` bits y absorbe `nonce` en el transcript.
    pub fn verify_pow(&mut self, nonce: u64, bits: u32) -> Result<(), ZkError> {
        if bits > 0 {
            let mut buf = [0u8; 72];
            buf[0..64].copy_from_slice(self.state.as_bytes());
            buf[64..72].copy_from_slice(&nonce.to_le_bytes());
            let h = hash512_with_domain(DOMAIN_FRI_POW, &buf);
            let head = u64::from_be_bytes(h.as_bytes()[0..8].try_into().unwrap());
            if head.leading_zeros() < bits {
                return Err(ZkError::InvalidRangeProof(
                    "Proof-of-Work (grinding) FRI inválido o insuficiente".into(),
                ));
            }
        }
        self.absorb_u64(b"fri_pow_nonce", nonce);
        Ok(())
    }

    /// Deriva `num_queries` índices de consulta en `[0, domain_size / 2)`.
    pub fn challenge_query_indices(&mut self, domain_size: usize, num_queries: usize) -> Vec<usize> {
        let half = domain_size / 2;
        let mut indices = Vec::with_capacity(num_queries);
        for _ in 0..num_queries {
            let raw = self.squeeze_bytes();
            let v = u64::from_le_bytes(raw[0..8].try_into().unwrap()) as usize;
            indices.push(v % half);
        }
        indices
    }
}

/// Hashea una fila completa de la traza (elementos en $\mathbb{F}_p$) como hoja Merkle BLAKE3-256 (sin allocaciones).
#[inline]
pub fn hash_trace_row(row: &[GoldilocksField]) -> StarkDigest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_TRACE_ROW_LEAF);
    for v in row {
        hasher.update(&v.to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Hashea una fila de segmentos del cociente (elementos en $\mathbb{F}_{p^2}$) como hoja Merkle BLAKE3-256 (sin allocaciones).
#[inline]
pub fn hash_quotient_row(row: &[GoldilocksExt2]) -> StarkDigest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_QUOTIENT_ROW_LEAF);
    for v in row {
        hasher.update(&v.to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Hashea una evaluación individual de FRI en $\mathbb{F}_{p^2}$ como hoja Merkle BLAKE3-256.
#[inline]
pub fn hash_fri_ext2_leaf(val: GoldilocksExt2) -> StarkDigest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_FRI_EXT2_LEAF);
    hasher.update(&val.to_le_bytes());
    *hasher.finalize().as_bytes()
}

#[inline]
fn hash_merkle_node(left: &StarkDigest, right: &StarkDigest) -> StarkDigest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_STARK_MERKLE_NODE);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Árbol Merkle binario completo de 32 bytes (BLAKE3-256) construido en paralelo para STARK/FRI.
#[derive(Clone, Debug)]
pub struct StarkMerkleTree {
    /// `layers[0]` = hojas (potencia de 2), `layers.last()` = `[root]`.
    layers: Vec<Vec<StarkDigest>>,
}

impl StarkMerkleTree {
    pub fn from_leaves(leaves: Vec<StarkDigest>) -> Result<Self, ZkError> {
        if leaves.is_empty() || !leaves.len().is_power_of_two() {
            return Err(ZkError::InvalidRangeProof(
                "Número de hojas Merkle STARK debe ser potencia de 2".into(),
            ));
        }
        let depth = leaves.len().trailing_zeros() as usize;
        let mut layers = Vec::with_capacity(depth + 1);
        layers.push(leaves);

        let threads = parallel_threads();
        while layers.last().unwrap().len() > 1 {
            let prev = layers.last().unwrap();
            let next_len = prev.len() / 2;

            #[cfg(not(target_arch = "wasm32"))]
            let next = if threads > 1 && next_len >= 1024 {
                let chunk = next_len.div_ceil(threads);
                let mut out = vec![[0u8; 32]; next_len];
                std::thread::scope(|s| {
                    for (t_idx, out_chunk) in out.chunks_mut(chunk).enumerate() {
                        let start = t_idx * chunk;
                        let prev_slice = &prev[start * 2..(start + out_chunk.len()) * 2];
                        s.spawn(move || {
                            for (dst, pair) in out_chunk.iter_mut().zip(prev_slice.chunks_exact(2)) {
                                *dst = hash_merkle_node(&pair[0], &pair[1]);
                            }
                        });
                    }
                });
                out
            } else {
                let mut out = Vec::with_capacity(next_len);
                for pair in prev.chunks_exact(2) {
                    out.push(hash_merkle_node(&pair[0], &pair[1]));
                }
                out
            };

            #[cfg(target_arch = "wasm32")]
            let next = {
                let _ = threads;
                let mut out = Vec::with_capacity(next_len);
                for pair in prev.chunks_exact(2) {
                    out.push(hash_merkle_node(&pair[0], &pair[1]));
                }
                out
            };

            layers.push(next);
        }

        Ok(Self { layers })
    }

    #[inline]
    pub fn root(&self) -> StarkDigest {
        self.layers.last().unwrap()[0]
    }

    pub fn siblings(&self, mut index: usize) -> Vec<StarkDigest> {
        let depth = self.layers.len().saturating_sub(1);
        let mut out = Vec::with_capacity(depth);
        for layer in &self.layers[..depth] {
            let sib = index ^ 1;
            out.push(layer[sib]);
            index >>= 1;
        }
        out
    }
}

/// Construye un `StarkMerkleTree` compacto de 32 bytes a partir de hojas ya hasheadas.
pub fn build_merkle_from_hashes(leaves: Vec<StarkDigest>) -> Result<StarkMerkleTree, ZkError> {
    StarkMerkleTree::from_leaves(leaves)
}

/// Extrae el camino de hermanos para un índice de hoja.
pub fn merkle_siblings(tree: &StarkMerkleTree, index: usize) -> Vec<StarkDigest> {
    tree.siblings(index)
}

/// Verifica una hoja pre-hasheada contra su raíz Merkle BLAKE3-256 (sin allocaciones).
pub fn verify_merkle_leaf_hash(
    root: &StarkDigest,
    total_leaves: usize,
    leaf_index: usize,
    leaf_hash: &StarkDigest,
    siblings: &[StarkDigest],
) -> bool {
    if !total_leaves.is_power_of_two() || leaf_index >= total_leaves {
        return false;
    }
    let expected_depth = total_leaves.trailing_zeros() as usize;
    if siblings.len() != expected_depth {
        return false;
    }
    let mut cur = *leaf_hash;
    let mut idx = leaf_index;
    for sib in siblings {
        cur = if idx & 1 == 0 {
            hash_merkle_node(&cur, sib)
        } else {
            hash_merkle_node(sib, &cur)
        };
        idx >>= 1;
    }
    &cur == root
}

/// Un paso de consulta FRI para las capas `1..k` (la capa 0 proviene directamente de DEEP).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriExt2LayerStep {
    pub index: usize,
    pub val_pos: GoldilocksExt2,
    pub val_neg: GoldilocksExt2,
    pub proof_pos: Vec<StarkDigest>,
    pub proof_neg: Vec<StarkDigest>,
}

/// Prueba FRI completa sobre coset en $\mathbb{F}_{p^2}$ acoplada a la capa 0 DEEP.
///
/// La capa 0 ($f_{\text{DEEP}}$) NO tiene Merkle propio: el verificador recalcula
/// `f_DEEP(x_pos)` y `f_DEEP(x_neg)` a partir de las filas autenticadas de traza y cociente,
/// pliega con `beta_0` y verifica su consistencia contra `layer_roots[0]` (capa 1) hasta
/// `final_const` (polinomio constante de grado 0 sobre dominio final de tamaño `blowup`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriExt2Proof {
    /// Raíces Merkle de las capas plegadas `1 .. log2(trace_len)`.
    pub layer_roots: Vec<StarkDigest>,
    /// Valor constante del polinomio final de grado 0 (tasa $\rho = 1/8$ preservada).
    pub final_const: GoldilocksExt2,
    /// Nonce de Proof-of-Work (grinding) previo al muestreo de consultas FRI (ZK-03).
    pub pow_nonce: u64,
    /// Por cada consulta, los pasos de apertura en `layer_roots[0..]`.
    pub query_steps: Vec<Vec<FriExt2LayerStep>>,
}

/// Ejecuta el commit + folding FRI sobre `layer0_evals` evaluado en el coset `coset_shift * D`
/// (donde `layer0_evals.len() == trace_len * blowup`, grado $< \text{trace\_len}$).
/// Devuelve `(FriExt2Proof, query_indices)` usando el transcript compartido.
pub fn fri_ext2_prove_from_layer0(
    layer0_evals: Vec<GoldilocksExt2>,
    blowup: usize,
    coset_shift: GoldilocksField,
    num_queries: usize,
    transcript: &mut StarkTranscript,
) -> Result<(FriExt2Proof, Vec<usize>), ZkError> {
    let domain0 = layer0_evals.len();
    if !domain0.is_power_of_two() || domain0 < blowup * 2 {
        return Err(ZkError::InvalidRangeProof(
            "Dominio FRI Ext2 inválido".into(),
        ));
    }

    let two_inv = GoldilocksField::new(2).inv();
    let mut cur_evals = layer0_evals;
    let mut cur_domain = domain0;
    let mut cur_shift = coset_shift;

    // Primera ronda de plegado (capa 0 -> capa 1): beta_0 se deriva antes de comprometer capa 1
    let mut layer_roots: Vec<StarkDigest> = Vec::new();
    let mut layer_evals_committed: Vec<Vec<GoldilocksExt2>> = Vec::new();
    let mut layer_trees: Vec<StarkMerkleTree> = Vec::new();
    let threads = parallel_threads();

    let mut is_first_layer = true;

    while cur_domain > blowup {
        if !is_first_layer {
            #[cfg(not(target_arch = "wasm32"))]
            let leaves: Vec<StarkDigest> = if threads > 1 && cur_evals.len() >= 2048 {
                let chunk = cur_evals.len().div_ceil(threads);
                let mut out = vec![[0u8; 32]; cur_evals.len()];
                std::thread::scope(|s| {
                    for (dst_chunk, src_chunk) in out.chunks_mut(chunk).zip(cur_evals.chunks(chunk)) {
                        s.spawn(move || {
                            for (dst, &val) in dst_chunk.iter_mut().zip(src_chunk.iter()) {
                                *dst = hash_fri_ext2_leaf(val);
                            }
                        });
                    }
                });
                out
            } else {
                cur_evals.iter().copied().map(hash_fri_ext2_leaf).collect()
            };
            #[cfg(target_arch = "wasm32")]
            let leaves: Vec<StarkDigest> =
                cur_evals.iter().copied().map(hash_fri_ext2_leaf).collect();

            let tree = build_merkle_from_hashes(leaves)?;
            let root = tree.root();
            transcript.absorb_digest(b"fri_layer_root", &root);
            layer_roots.push(root);
            layer_evals_committed.push(cur_evals.clone());
            layer_trees.push(tree);
        }
        is_first_layer = false;

        let beta = transcript.challenge_ext2();
        let half = cur_domain / 2;
        let omega = GoldilocksField::primitive_root_of_unity(cur_domain);
        let omega_inv = omega.inv();
        let shift_inv = cur_shift.inv();

        #[cfg(not(target_arch = "wasm32"))]
        let next = if threads > 1 && half >= 4096 {
            let chunk = half.div_ceil(threads);
            let mut out = vec![GoldilocksExt2::ZERO; half];
            let evals_ref = &cur_evals;
            std::thread::scope(|s| {
                for (t_idx, dst_chunk) in out.chunks_mut(chunk).enumerate() {
                    let start = t_idx * chunk;
                    s.spawn(move || {
                        let mut x_inv = shift_inv * omega_inv.pow(start as u64);
                        for (local_i, dst) in dst_chunk.iter_mut().enumerate() {
                            let i = start + local_i;
                            let f_pos = evals_ref[i];
                            let f_neg = evals_ref[i + half];
                            let even = (f_pos + f_neg).mul_base(two_inv);
                            let odd = (f_pos - f_neg).mul_base(two_inv * x_inv);
                            *dst = even + beta * odd;
                            x_inv = x_inv * omega_inv;
                        }
                    });
                }
            });
            out
        } else {
            let mut x_inv = shift_inv;
            let mut out = Vec::with_capacity(half);
            for i in 0..half {
                let f_pos = cur_evals[i];
                let f_neg = cur_evals[i + half];
                let even = (f_pos + f_neg).mul_base(two_inv);
                let odd = (f_pos - f_neg).mul_base(two_inv * x_inv);
                out.push(even + beta * odd);
                x_inv = x_inv * omega_inv;
            }
            out
        };

        #[cfg(target_arch = "wasm32")]
        let next = {
            let _ = threads;
            let mut x_inv = shift_inv;
            let mut out = Vec::with_capacity(half);
            for i in 0..half {
                let f_pos = cur_evals[i];
                let f_neg = cur_evals[i + half];
                let even = (f_pos + f_neg).mul_base(two_inv);
                let odd = (f_pos - f_neg).mul_base(two_inv * x_inv);
                out.push(even + beta * odd);
                x_inv = x_inv * omega_inv;
            }
            out
        };

        cur_evals = next;
        cur_domain = half;
        cur_shift = cur_shift.square();
    }

    // Al llegar a cur_domain == blowup, un polinomio válido de grado < trace_len ha plegado a grado 0 (constante).
    let final_const = cur_evals[0];
    for &v in &cur_evals[1..] {
        if v != final_const {
            return Err(ZkError::InvalidRangeProof(
                "El polinomio DEEP no plegó a una constante de grado 0 (restricción AIR violada)"
                    .into(),
            ));
        }
    }
    transcript.absorb_ext2(b"fri_final_const", final_const);
    let pow_nonce = transcript.grind_pow(FRI_POW_GRINDING_BITS);

    let query_indices = transcript.challenge_query_indices(domain0, num_queries);
    let mut query_steps = Vec::with_capacity(num_queries);

    for &idx0 in &query_indices {
        let mut steps = Vec::with_capacity(layer_evals_committed.len());
        let mut idx = idx0;
        for (l, evals) in layer_evals_committed.iter().enumerate() {
            let half = evals.len() / 2;
            idx %= half;
            let val_pos = evals[idx];
            let val_neg = evals[idx + half];
            let proof_pos = merkle_siblings(&layer_trees[l], idx);
            let proof_neg = merkle_siblings(&layer_trees[l], idx + half);
            steps.push(FriExt2LayerStep {
                index: idx,
                val_pos,
                val_neg,
                proof_pos,
                proof_neg,
            });
        }
        query_steps.push(steps);
    }

    Ok((
        FriExt2Proof {
            layer_roots,
            final_const,
            pow_nonce,
            query_steps,
        },
        query_indices,
    ))
}

/// Verifica la prueba FRI Ext2 dadas las evaluaciones recalculadas en capa 0 `(val_pos, val_neg)`
/// para cada consulta derivada del transcript compartido.
pub fn fri_ext2_verify_with_layer0(
    proof: &FriExt2Proof,
    domain0: usize,
    blowup: usize,
    coset_shift: GoldilocksField,
    num_queries: usize,
    transcript: &mut StarkTranscript,
    layer0_pairs: &[(GoldilocksExt2, GoldilocksExt2)],
) -> Result<(), ZkError> {
    if !domain0.is_power_of_two() || domain0 < blowup * 2 {
        return Err(ZkError::InvalidRangeProof(
            "Dominio FRI Ext2 inválido en verificación".into(),
        ));
    }
    let expected_total_folds = (domain0 / blowup).trailing_zeros() as usize;
    let expected_committed_layers = expected_total_folds.saturating_sub(1);

    if proof.layer_roots.len() != expected_committed_layers {
        return Err(ZkError::InvalidRangeProof(
            "Cantidad de capas FRI Ext2 no coincide con el tamaño de dominio".into(),
        ));
    }
    if proof.query_steps.len() != num_queries || layer0_pairs.len() != num_queries {
        return Err(ZkError::InvalidRangeProof(
            "Cantidad de consultas FRI Ext2 inválida".into(),
        ));
    }

    // Reconstruir todos los desafíos beta_0 .. beta_{k-1} exactamente en el mismo orden
    let mut betas = Vec::with_capacity(expected_total_folds);
    betas.push(transcript.challenge_ext2()); // beta_0 (capa 0 -> capa 1)
    for root in &proof.layer_roots {
        transcript.absorb_digest(b"fri_layer_root", root);
        betas.push(transcript.challenge_ext2());
    }
    transcript.absorb_ext2(b"fri_final_const", proof.final_const);
    transcript.verify_pow(proof.pow_nonce, FRI_POW_GRINDING_BITS)?;

    let expected_indices = transcript.challenge_query_indices(domain0, num_queries);
    let two_inv = GoldilocksField::new(2)
        .try_inv()
        .ok_or_else(|| ZkError::InvalidRangeProof("Inverso de 2 inválido".into()))?;

    for (q_idx, steps) in proof.query_steps.iter().enumerate() {
        if steps.len() != expected_committed_layers {
            return Err(ZkError::InvalidRangeProof(
                "Pasos FRI Ext2 incompletos en consulta".into(),
            ));
        }

        let mut idx = expected_indices[q_idx];
        let mut cur_domain = domain0;
        let mut cur_shift = coset_shift;

        // Plegado capa 0 -> capa 1 usando los valores recalculados desde DEEP
        let (f0_pos, f0_neg) = layer0_pairs[q_idx];
        let omega0 = GoldilocksField::primitive_root_of_unity(cur_domain);
        let x0 = cur_shift * omega0.pow(idx as u64);
        let x0_inv = x0
            .try_inv()
            .ok_or_else(|| ZkError::InvalidRangeProof("Punto de evaluación nulo en FRI capa 0".into()))?;
        let even0 = (f0_pos + f0_neg).mul_base(two_inv);
        let odd0 = (f0_pos - f0_neg).mul_base(two_inv * x0_inv);
        let mut expected_val = even0 + betas[0] * odd0;

        cur_domain /= 2;
        cur_shift = cur_shift.square();

        // Capas comprometidas 1 .. k-1
        for (l, step) in steps.iter().enumerate() {
            let half = cur_domain / 2;
            let expected_idx = idx % half;
            if step.index != expected_idx {
                return Err(ZkError::InvalidRangeProof(
                    "Índice de consulta FRI Ext2 manipulado".into(),
                ));
            }

            // Verificar que el plegado de la capa anterior coincide con la apertura actual
            let chosen = if (idx % cur_domain) < half {
                step.val_pos
            } else {
                step.val_neg
            };
            if expected_val != chosen {
                return Err(ZkError::InvalidRangeProof(
                    "Inconsistencia de plegado FRI Ext2".into(),
                ));
            }

            // Verificar pertenencia Merkle BLAKE3-512 de ambos puntos en capa l+1
            if !verify_merkle_leaf_hash(
                &proof.layer_roots[l],
                cur_domain,
                expected_idx,
                &hash_fri_ext2_leaf(step.val_pos),
                &step.proof_pos,
            ) || !verify_merkle_leaf_hash(
                &proof.layer_roots[l],
                cur_domain,
                expected_idx + half,
                &hash_fri_ext2_leaf(step.val_neg),
                &step.proof_neg,
            ) {
                return Err(ZkError::InvalidRangeProof(
                    "Verificación Merkle fallida en capa FRI Ext2".into(),
                ));
            }

            // Plegar hacia la siguiente capa
            let omega = GoldilocksField::primitive_root_of_unity(cur_domain);
            let x = cur_shift * omega.pow(expected_idx as u64);
            let x_inv = x
                .try_inv()
                .ok_or_else(|| ZkError::InvalidRangeProof("Punto de evaluación nulo en capa FRI".into()))?;
            let even = (step.val_pos + step.val_neg).mul_base(two_inv);
            let odd = (step.val_pos - step.val_neg).mul_base(two_inv * x_inv);
            expected_val = even + betas[l + 1] * odd;

            idx = expected_idx;
            cur_domain = half;
            cur_shift = cur_shift.square();
        }

        // Consistencia con la constante final de grado 0
        if expected_val != proof.final_const {
            return Err(ZkError::InvalidRangeProof(
                "Evaluación final FRI Ext2 no coincide con la constante de grado 0".into(),
            ));
        }
    }

    Ok(())
}

/// Deriva los índices de consulta esperados avanzando una copia del transcript de capas FRI
/// (permite al verificador obtener los índices para abrir traza y cociente antes de validar FRI).
pub fn fri_ext2_derive_query_indices(
    proof: &FriExt2Proof,
    domain0: usize,
    blowup: usize,
    num_queries: usize,
    transcript_after_gamma: &StarkTranscript,
) -> Result<Vec<usize>, ZkError> {
    if !domain0.is_power_of_two() || domain0 < blowup * 2 {
        return Err(ZkError::InvalidRangeProof("Dominio FRI inválido".into()));
    }
    let expected_total_folds = (domain0 / blowup).trailing_zeros() as usize;
    let expected_committed_layers = expected_total_folds.saturating_sub(1);
    if proof.layer_roots.len() != expected_committed_layers {
        return Err(ZkError::InvalidRangeProof(
            "Cantidad de raíces FRI inválida".into(),
        ));
    }
    let mut t = transcript_after_gamma.clone();
    let _ = t.challenge_ext2(); // beta_0
    for root in &proof.layer_roots {
        t.absorb_digest(b"fri_layer_root", root);
        let _ = t.challenge_ext2();
    }
    t.absorb_ext2(b"fri_final_const", proof.final_const);
    t.verify_pow(proof.pow_nonce, FRI_POW_GRINDING_BITS)?;
    Ok(t.challenge_query_indices(domain0, num_queries))
}
