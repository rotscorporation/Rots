//! Circuito AIR sobre `Plonky3 KoalaBear` ($\mathbb{F}_{p^4}$, 124 bits de seguridad) para probar en lote
//! la inclusión Merkle **100 % in-circuit** de cientos de `CrossShardReceipt` en una única prueba STARK compacta.
//!
//! Todas las compresiones Merkle 2-a-1 (8 rondas SPN cúbicas sobre ancho 16 en `KoalaBear` con feedforward
//! Davies-Meyer), la selección izquierda/derecha (`is_right * (1 - is_right) == 0`), el encadenamiento de
//! cada camino hasta `public_outgoing_receipts_root` y el acumulador criptográfico de `receipt_ids` se
//! verifican algebraicamente dentro del AIR de Plonky3 (cierra C-01).

use rots_crypto_hash::Hash512;

use crate::error::ZkError;

/// Profundidad máxima de un camino Merkle de recibos (soporta hasta 2^32 recibos por bloque).
pub const MAX_RECEIPT_MERKLE_DEPTH: usize = 32;
/// Tamaño máximo de un lote de recibos en `ReceiptBatchStarkProof` (AUD10-B03).
pub const MAX_RECEIPT_BATCH_SIZE: u32 = 4_096;
/// Longitud mínima de traza AIR de recibos (AUD10-B03).
pub const MIN_RECEIPT_TRACE_LEN: usize = 16;
/// Longitud máxima de traza AIR de recibos (AUD10-B03).
pub const MAX_RECEIPT_TRACE_LEN: usize = 65_536;

/// Ancho del digest Merkle nativo en elementos de campo `KoalaBear` (8 * 31 bits = 248 bits).
pub const KOALA_DIGEST_ELEMS: usize = 8;
/// Ancho del estado de permutación SPN 2-a-1 (`left[8] || right[8]`).
const PERM_WIDTH: usize = 16;
/// Número de rondas completas de la permutación SPN cúbica sobre `KoalaBear`.
const NUM_PERM_ROUNDS: usize = 8;

/// Módulo primo del campo `KoalaBear`: $p = 2^{31} - 2^{24} + 1 = 2\,130\,706\,433$.
const KOALA_PRIME: u64 = 2_130_706_433;

/// Diagonal MDS para la permutación SPN de ancho 16 sobre `KoalaBear`.
const MDS_DIAG_16: [u32; PERM_WIDTH] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
];

/// Diagonal MDS para el acumulador de absorción de ancho 8 sobre `KoalaBear`.
const MDS_DIAG_8: [u32; KOALA_DIGEST_ELEMS] = [2, 3, 5, 7, 11, 13, 17, 19];

/// Genera de forma determinista la constante de ronda `(round, col)` en `KoalaBear` (< p).
#[inline]
pub(crate) const fn perm_round_constant(round: usize, col: usize) -> u32 {
    let x = ((round as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        ^ ((col as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    let mixed = (x ^ (x >> 30)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((mixed ^ (mixed >> 31)) as u32) & 0x3FFF_FFFF
}

#[inline]
const fn koala_add(a: u32, b: u32) -> u32 {
    (((a as u64) + (b as u64)) % KOALA_PRIME) as u32
}

#[inline]
const fn koala_mul(a: u32, b: u32) -> u32 {
    (((a as u64) * (b as u64)) % KOALA_PRIME) as u32
}

#[inline]
const fn koala_cube(x: u32) -> u32 {
    koala_mul(koala_mul(x, x), x)
}

/// Evalúa 1 ronda de la permutación SPN de ancho 16 en aritmética entera modular `KoalaBear`.
/// En la ronda 1 (tras la capa no lineal S-box + difusión MDS de la ronda 0), inyecta un desplazamiento
/// de constantes exclusivo para nivel hoja (`is_leaf_level == true`), cerrando el bypass lineal sobre `sib` (AUD7-M01).
#[inline]
pub(crate) fn koala_perm_round_u32_with_domain(
    state: &[u32; PERM_WIDTH],
    round: usize,
    is_leaf_level: bool,
) -> [u32; PERM_WIDTH] {
    let mut y = [0u32; PERM_WIDTH];
    let mut sum = 0u32;
    for j in 0..PERM_WIDTH {
        let mut rc = perm_round_constant(round, j);
        if round == 1 && is_leaf_level {
            rc = koala_add(rc, perm_leaf_domain_delta(j));
        }
        let x = koala_add(state[j], rc);
        let x3 = koala_cube(x);
        y[j] = x3;
        sum = koala_add(sum, x3);
    }
    let mut out = [0u32; PERM_WIDTH];
    for j in 0..PERM_WIDTH {
        out[j] = koala_add(koala_mul(y[j], MDS_DIAG_16[j]), sum);
    }
    out
}

/// Constantes deterministas de separación de dominio hoja vs nodo interno inyectadas en la ronda 1 (AUD7-M01).
#[inline]
pub(crate) const fn perm_leaf_domain_delta(col: usize) -> u32 {
    let x = ((col as u64 + 73).wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ 0x517C_C1B7_2722_0A95;
    let mixed = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    (((mixed ^ (mixed >> 31)) as u32) & 0x3FFF_FFFF) | 1
}

/// Genera de forma determinista la constante de ronda `(round, col)` para el acumulador de 8 rondas en `KoalaBear`.
#[inline]
pub(crate) const fn acc_round_constant(round: usize, col: usize) -> u32 {
    let x = ((round as u64 + 17).wrapping_mul(0xD1B5_4A32_D192_ED03))
        ^ ((col as u64 + 31).wrapping_mul(0x94D0_49BB_1331_11EB));
    let mixed = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    ((mixed ^ (mixed >> 31)) as u32) & 0x3FFF_FFFF
}

/// Compresión Merkle 2-a-1 nativa sobre `KoalaBear` con separación criptográfica no lineal de dominio hoja/nodo:
/// 8 rondas SPN (con constantes de dominio hoja inyectadas en ronda 1 tras la difusión de ronda 0) + feedforward Davies-Meyer (AUD7-M01).
pub fn koala_merkle_compress_with_domain(
    left: &[u32; KOALA_DIGEST_ELEMS],
    right: &[u32; KOALA_DIGEST_ELEMS],
    is_leaf_level: bool,
) -> [u32; KOALA_DIGEST_ELEMS] {
    let mut state = [0u32; PERM_WIDTH];
    state[..KOALA_DIGEST_ELEMS].copy_from_slice(left);
    state[KOALA_DIGEST_ELEMS..].copy_from_slice(right);
    for r in 0..NUM_PERM_ROUNDS {
        state = koala_perm_round_u32_with_domain(&state, r, is_leaf_level);
    }
    let mut out = [0u32; KOALA_DIGEST_ELEMS];
    for j in 0..KOALA_DIGEST_ELEMS {
        out[j] = koala_add(state[j], left[j]);
    }
    out
}

/// Compresión Merkle 2-a-1 nativa sobre `KoalaBear` (nodo interno).
pub fn koala_merkle_compress(
    left: &[u32; KOALA_DIGEST_ELEMS],
    right: &[u32; KOALA_DIGEST_ELEMS],
) -> [u32; KOALA_DIGEST_ELEMS] {
    koala_merkle_compress_with_domain(left, right, false)
}

/// Proyecta un `Hash512` (ej. `receipt_id`) a un digest canónico de 8 elementos `KoalaBear`.
pub fn hash512_to_koala_digest(h: &Hash512) -> [u32; KOALA_DIGEST_ELEMS] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ROTS-KOALA-RECEIPT-LEAF-V1");
    hasher.update(h.as_bytes());
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let mut out = [0u32; KOALA_DIGEST_ELEMS];
    for i in 0..KOALA_DIGEST_ELEMS {
        out[i] = u32::from_le_bytes(bytes[i * 4..(i + 1) * 4].try_into().unwrap()) & 0x3FFF_FFFF;
    }
    out
}

/// Empaqueta un digest raíz `KoalaBear` de 8 elementos en un `Hash512` determinista y biyectivo.
pub fn koala_digest_to_hash512(digest: &[u32; KOALA_DIGEST_ELEMS]) -> Hash512 {
    let mut raw = [0u8; 64];
    for i in 0..KOALA_DIGEST_ELEMS {
        raw[i * 4..(i + 1) * 4].copy_from_slice(&digest[i].to_le_bytes());
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ROTS-KOALA-RECEIPT-ROOT-CHECK-V1");
    hasher.update(&raw[..32]);
    raw[32..64].copy_from_slice(hasher.finalize().as_bytes());
    Hash512::from_bytes(raw)
}

/// Extrae y valida un digest raíz `KoalaBear` desde un `Hash512` previamente empaquetado.
pub fn hash512_to_koala_root(root: &Hash512) -> Result<[u32; KOALA_DIGEST_ELEMS], ZkError> {
    let raw = root.as_bytes();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ROTS-KOALA-RECEIPT-ROOT-CHECK-V1");
    hasher.update(&raw[..32]);
    if hasher.finalize().as_bytes() != &raw[32..64] {
        return Err(ZkError::InvalidSignature(
            "outgoing_receipts_root no es una raíz Merkle KoalaBear válida".into(),
        ));
    }
    let mut out = [0u32; KOALA_DIGEST_ELEMS];
    for i in 0..KOALA_DIGEST_ELEMS {
        let v = u32::from_le_bytes(raw[i * 4..(i + 1) * 4].try_into().unwrap());
        if (v as u64) >= KOALA_PRIME {
            return Err(ZkError::InvalidSignature(
                "Elemento fuera del campo KoalaBear en outgoing_receipts_root".into(),
            ));
        }
        out[i] = v;
    }
    Ok(out)
}

/// Prueba de inclusión Merkle nativa sobre `KoalaBear` para un `CrossShardReceipt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KoalaReceiptMerkleProof {
    /// Hermanos del camino desde la hoja hasta la raíz.
    pub siblings: Vec<[u32; KOALA_DIGEST_ELEMS]>,
    /// `true` si el nodo actual es hijo derecho en ese nivel (el hermano está a la izquierda).
    pub is_right: Vec<bool>,
}

impl KoalaReceiptMerkleProof {
    /// Verifica fuera de circuito que `receipt_id` alcanza `expected_root` en el árbol KoalaBear.
    pub fn verify(&self, expected_root: &Hash512, receipt_id: &Hash512) -> bool {
        if self.siblings.is_empty()
            || self.siblings.len() != self.is_right.len()
            || self.siblings.len() > MAX_RECEIPT_MERKLE_DEPTH
        {
            return false;
        }
        let Ok(root_elems) = hash512_to_koala_root(expected_root) else {
            return false;
        };
        let mut cur = hash512_to_koala_digest(receipt_id);
        for (level_idx, (sib, &right)) in self.siblings.iter().zip(self.is_right.iter()).enumerate() {
            // Rechazar elementos fuera del campo KoalaBear (AUD4-C07)
            if sib.iter().any(|&v| (v as u64) >= KOALA_PRIME) {
                return false;
            }
            let is_leaf_level = level_idx == 0;
            cur = if right {
                koala_merkle_compress_with_domain(sib, &cur, is_leaf_level)
            } else {
                koala_merkle_compress_with_domain(&cur, sib, is_leaf_level)
            };
        }
        cur == root_elems
    }
}

/// Testigo de inclusión Merkle de un `CrossShardReceipt` (`receipt_id`) dentro de `outgoing_receipts_root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptInclusionWitness {
    pub receipt_id: Hash512,
    pub merkle_proof: KoalaReceiptMerkleProof,
}

/// Prueba STARK compacta que demuestra **in-circuit** la inclusión Merkle de `batch_size` recibos
/// cross-shard bajo `outgoing_receipts_root` sobre `Plonky3 KoalaBear` ($\mathbb{F}_{p^4}$).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptBatchStarkProof {
    pub batch_size: u32,
    pub trace_len: usize,
    pub outgoing_receipts_root: Hash512,
    pub proof_bytes: Vec<u8>,
}

/// Número mágico para serialización binaria de `ReceiptBatchStarkProof` v4 (in-circuit Merkle).
pub const RECEIPT_BATCH_STARK_MAGIC: [u8; 4] = *b"RCP4";

impl ReceiptBatchStarkProof {
    /// Serializa la prueba STARK de lote de recibos a bytes canónicos.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 + 4 + 4 + 64 + 4 + self.proof_bytes.len());
        buf.extend_from_slice(&RECEIPT_BATCH_STARK_MAGIC);
        buf.extend_from_slice(&self.batch_size.to_le_bytes());
        buf.extend_from_slice(&(self.trace_len as u32).to_le_bytes());
        buf.extend_from_slice(self.outgoing_receipts_root.as_bytes());
        buf.extend_from_slice(&(self.proof_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.proof_bytes);
        buf
    }

    /// Deserializa `ReceiptBatchStarkProof` desde bytes canónicos con cotas anti-OOM/DoS (AUD7-M02).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        const MAX_RECEIPT_PROOF_BYTES: usize = 4 * 1024 * 1024;

        if bytes.len() < 80 {
            return Err(ZkError::Serialization(
                "ReceiptBatchStarkProof truncada".into(),
            ));
        }
        if bytes.len() > 80 + MAX_RECEIPT_PROOF_BYTES {
            return Err(ZkError::Serialization(
                "ReceiptBatchStarkProof excede el límite máximo de 4 MiB".into(),
            ));
        }
        if bytes[0..4] != RECEIPT_BATCH_STARK_MAGIC {
            return Err(ZkError::Serialization(
                "Magic inválido en ReceiptBatchStarkProof".into(),
            ));
        }
        let batch_size = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if batch_size == 0 || batch_size > MAX_RECEIPT_BATCH_SIZE {
            return Err(ZkError::Serialization(
                "batch_size fuera de rango en ReceiptBatchStarkProof".into(),
            ));
        }
        let trace_len = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        if !trace_len.is_power_of_two()
            || !(MIN_RECEIPT_TRACE_LEN..=MAX_RECEIPT_TRACE_LEN).contains(&trace_len)
        {
            return Err(ZkError::Serialization(
                "trace_len inválido en ReceiptBatchStarkProof".into(),
            ));
        }
        let outgoing_receipts_root = Hash512::from_bytes(bytes[12..76].try_into().unwrap());
        let proof_len = u32::from_le_bytes(bytes[76..80].try_into().unwrap()) as usize;
        if proof_len == 0 || proof_len > MAX_RECEIPT_PROOF_BYTES {
            return Err(ZkError::Serialization(
                "proof_len fuera de rango en ReceiptBatchStarkProof".into(),
            ));
        }
        let expected_len = 80usize.checked_add(proof_len).ok_or_else(|| {
            ZkError::Serialization("Overflow de longitud en ReceiptBatchStarkProof".into())
        })?;
        if bytes.len() != expected_len {
            return Err(ZkError::Serialization(
                "Longitud de payload inválida en ReceiptBatchStarkProof".into(),
            ));
        }
        Ok(Self {
            batch_size,
            trace_len,
            outgoing_receipts_root,
            proof_bytes: bytes[80..80 + proof_len].to_vec(),
        })
    }
}

/// Hoja de relleno con dominio dedicado (distinto de `ROTS-KOALA-RECEIPT-LEAF-V1`)
/// para impedir que `Hash512::ZERO` pueda probarse como recibo válido en árboles no potencia de 2.
fn koala_empty_pad_leaf() -> [u32; KOALA_DIGEST_ELEMS] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ROTS-KOALA-RECEIPT-EMPTY-PAD-V1");
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let mut out = [0u32; KOALA_DIGEST_ELEMS];
    for i in 0..KOALA_DIGEST_ELEMS {
        out[i] = u32::from_le_bytes(bytes[i * 4..(i + 1) * 4].try_into().unwrap()) & 0x3FFF_FFFF;
    }
    out
}

/// Construye el árbol Merkle nativo sobre `KoalaBear` (rellenando a potencia de 2 >= 2 con hojas de padding
/// de dominio separado) para todos los `receipt_id` de un bloque y extrae `(outgoing_receipts_root, witnesses)`
/// para los índices seleccionados `selected_indices`.
pub fn build_receipt_witnesses(
    all_receipt_ids: &[Hash512],
    selected_indices: &[usize],
) -> Result<(Hash512, Vec<ReceiptInclusionWitness>), ZkError> {
    if all_receipt_ids.is_empty() || selected_indices.is_empty() {
        return Err(ZkError::InvalidSignature(
            "La lista de recibos o índices seleccionados no puede estar vacía".into(),
        ));
    }
    if all_receipt_ids.iter().any(|rid| rid.is_zero()) {
        return Err(ZkError::InvalidSignature(
            "Hash512::ZERO prohibido como receipt_id en build_receipt_witnesses".into(),
        ));
    }
    let padded_len = all_receipt_ids.len().max(2).next_power_of_two();
    let mut levels: Vec<Vec<[u32; KOALA_DIGEST_ELEMS]>> = Vec::new();
    let mut leaf_layer = Vec::with_capacity(padded_len);
    for rid in all_receipt_ids {
        leaf_layer.push(hash512_to_koala_digest(rid));
    }
    let empty_pad_leaf = koala_empty_pad_leaf();
    while leaf_layer.len() < padded_len {
        leaf_layer.push(empty_pad_leaf);
    }
    levels.push(leaf_layer);

    while levels.last().unwrap().len() > 1 {
        let is_leaf_level = levels.len() == 1;
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            next.push(koala_merkle_compress_with_domain(&pair[0], &pair[1], is_leaf_level));
        }
        levels.push(next);
    }

    let root_elems = levels.last().unwrap()[0];
    let root = koala_digest_to_hash512(&root_elems);

    let mut witnesses = Vec::with_capacity(selected_indices.len());
    for &idx in selected_indices {
        if idx >= all_receipt_ids.len() {
            return Err(ZkError::InvalidSignature(format!(
                "Índice de recibo fuera de rango: {idx} >= {}",
                all_receipt_ids.len()
            )));
        }
        let mut siblings = Vec::with_capacity(levels.len().saturating_sub(1));
        let mut is_right = Vec::with_capacity(levels.len().saturating_sub(1));
        let mut cur_idx = idx;
        for level in &levels[..levels.len() - 1] {
            if cur_idx % 2 == 1 {
                is_right.push(true);
                siblings.push(level[cur_idx - 1]);
            } else {
                is_right.push(false);
                siblings.push(level[cur_idx + 1]);
            }
            cur_idx /= 2;
        }
        witnesses.push(ReceiptInclusionWitness {
            receipt_id: all_receipt_ids[idx],
            merkle_proof: KoalaReceiptMerkleProof { siblings, is_right },
        });
    }

    Ok((root, witnesses))
}

#[cfg(feature = "plonky3-prover")]
mod koala_receipt_air {
    use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
    use p3_challenger::DuplexChallenger;
    use p3_commit::ExtensionMmcs;
    use p3_dft::Radix2DitParallel;
    use p3_field::extension::BinomialExtensionField;
    use p3_field::{Field, PrimeCharacteristicRing};
    use p3_fri::{FriParameters, TwoAdicFriPcs};
    use p3_koala_bear::{default_koalabear_poseidon2_16, KoalaBear, Poseidon2KoalaBear};
    use p3_matrix::dense::RowMajorMatrix;
    use p3_merkle_tree::MerkleTreeMmcs;
    use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
    use p3_uni_stark::{prove, verify, Proof, StarkConfig};
    use rots_crypto_hash::Hash512;

    use super::{
        hash512_to_koala_digest, hash512_to_koala_root, perm_round_constant,
        ReceiptBatchStarkProof, ReceiptInclusionWitness, KOALA_DIGEST_ELEMS,
        MAX_RECEIPT_BATCH_SIZE, MAX_RECEIPT_TRACE_LEN, MIN_RECEIPT_TRACE_LEN,
        MDS_DIAG_16, MDS_DIAG_8, NUM_PERM_ROUNDS, PERM_WIDTH,
    };
    use crate::error::ZkError;

    type KoalaVal = KoalaBear;
    type KoalaPerm = Poseidon2KoalaBear<16>;
    type KoalaHash = PaddingFreeSponge<KoalaPerm, 16, 8, 8>;
    type KoalaCompress = TruncatedPermutation<KoalaPerm, 2, 8, 16>;
    type KoalaValMmcs = MerkleTreeMmcs<
        <KoalaVal as Field>::Packing,
        <KoalaVal as Field>::Packing,
        KoalaHash,
        KoalaCompress,
        2,
        8,
    >;
    type KoalaChallenge = BinomialExtensionField<KoalaVal, 4>;
    type KoalaChallengeMmcs = ExtensionMmcs<KoalaVal, KoalaChallenge, KoalaValMmcs>;
    type KoalaChallenger = DuplexChallenger<KoalaVal, KoalaPerm, 16, 8>;
    type KoalaDft = Radix2DitParallel<KoalaVal>;
    type KoalaPcs = TwoAdicFriPcs<KoalaVal, KoalaDft, KoalaValMmcs, KoalaChallengeMmcs>;
    type KoalaStarkConfig = StarkConfig<KoalaPcs, KoalaChallenge, KoalaChallenger>;

    // Layout de columnas de `KoalaReceiptBatchAir` (grado máximo de restricciones = 3):
    // [0..8]     cur[8]
    // [8..16]    sib[8]
    // [16]       is_right
    // [17]       is_step
    // [18]       in_receipt
    // [19]       is_receipt_start
    // [20]       is_receipt_end
    // [21]       count
    // [22..30]   acc[8]
    // [30..86]   acc_r1..acc_r7 (7 estados intermedios de 8 columnas del acumulador SPN de 8 rondas)
    // [86..94]   acc_absorbed[8] (ronda 8 + feedforward Davies-Meyer `acc[j]`)
    // [94..110]  s0[16] = [left[8] (+ dominio hoja/nodo en s0[0]), right[8]]
    // [110..222] r1..r7 (7 estados intermedios de 16 columnas)
    // [222..230] r8[8] = digest padre (ronda 7 + s0[0..8])
    const COL_CUR: usize = 0;
    const COL_SIB: usize = 8;
    const COL_IS_RIGHT: usize = 16;
    const COL_IS_STEP: usize = 17;
    const COL_IN_RECEIPT: usize = 18;
    const COL_IS_START: usize = 19;
    const COL_IS_END: usize = 20;
    const COL_COUNT: usize = 21;
    const COL_ACC: usize = 22;
    const COL_ACC_R1: usize = 30;
    const COL_ACC_ABS: usize = COL_ACC_R1 + (NUM_PERM_ROUNDS - 1) * KOALA_DIGEST_ELEMS; // 86
    const COL_S0: usize = COL_ACC_ABS + KOALA_DIGEST_ELEMS; // 94
    const COL_R1: usize = COL_S0 + PERM_WIDTH; // 110
    const COL_R8: usize = COL_R1 + (NUM_PERM_ROUNDS - 1) * PERM_WIDTH; // 222
    const NUM_COLS: usize = COL_R8 + KOALA_DIGEST_ELEMS; // 230

    // Valores públicos: public_root[8] || public_receipts_commitment[8] || public_batch_size[1] || public_trace_len[1]
    const NUM_PUBLIC_VALUES: usize = KOALA_DIGEST_ELEMS * 2 + 2;

    fn make_koala_config() -> KoalaStarkConfig {
        let perm = default_koalabear_poseidon2_16();
        let hash = KoalaHash::new(perm.clone());
        let compress = KoalaCompress::new(perm.clone());
        let val_mmcs = KoalaValMmcs::new(hash, compress, 0);
        let challenge_mmcs = KoalaChallengeMmcs::new(val_mmcs.clone());
        let dft = KoalaDft::default();
        let fri_params = FriParameters {
            log_blowup: 3,
            log_final_poly_len: 2,
            max_log_arity: 1,
            num_queries: 64,
            batch_proof_of_work_bits: 0,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: 20,
            mmcs: challenge_mmcs,
        };
        let pcs = KoalaPcs::new(dft, val_mmcs, fri_params);
        let challenger = KoalaChallenger::new(perm);
        KoalaStarkConfig::new(pcs, challenger)
    }

    #[inline]
    fn u32_to_koala8(v: &[u32; KOALA_DIGEST_ELEMS]) -> [KoalaVal; KOALA_DIGEST_ELEMS] {
        core::array::from_fn(|i| KoalaVal::from_u32(v[i]))
    }

    /// Ejecuta las 8 rondas completas SPN + feedforward Davies-Meyer del acumulador de recibos
    /// (cierra R2-C03: elimina la invertibilidad trivial en O(1) de 1 sola ronda).
    #[inline]
    fn acc_absorb_rounds(
        acc: &[KoalaVal; KOALA_DIGEST_ELEMS],
        leaf: &[KoalaVal; KOALA_DIGEST_ELEMS],
    ) -> (
        [[KoalaVal; KOALA_DIGEST_ELEMS]; NUM_PERM_ROUNDS - 1],
        [KoalaVal; KOALA_DIGEST_ELEMS],
    ) {
        let mut inter = [[KoalaVal::ZERO; KOALA_DIGEST_ELEMS]; NUM_PERM_ROUNDS - 1];
        let mut st = [KoalaVal::ZERO; KOALA_DIGEST_ELEMS];
        for j in 0..KOALA_DIGEST_ELEMS {
            st[j] = acc[j] + leaf[j];
        }
        for r in 0..NUM_PERM_ROUNDS {
            let mut y = [KoalaVal::ZERO; KOALA_DIGEST_ELEMS];
            let mut sum = KoalaVal::ZERO;
            for j in 0..KOALA_DIGEST_ELEMS {
                let x = st[j] + KoalaVal::from_u32(super::acc_round_constant(r, j));
                let x3 = x * x * x;
                y[j] = x3;
                sum += x3;
            }
            let mut next = [KoalaVal::ZERO; KOALA_DIGEST_ELEMS];
            for j in 0..KOALA_DIGEST_ELEMS {
                next[j] = y[j] * KoalaVal::from_u32(MDS_DIAG_8[j]) + sum;
            }
            if r + 1 < NUM_PERM_ROUNDS {
                inter[r] = next;
                st = next;
            } else {
                // Feedforward Davies-Meyer (+ acc[j])
                for j in 0..KOALA_DIGEST_ELEMS {
                    next[j] += acc[j];
                }
                return (inter, next);
            }
        }
        unreachable!()
    }

    #[inline]
    fn acc_absorb_step(
        acc: &[KoalaVal; KOALA_DIGEST_ELEMS],
        leaf: &[KoalaVal; KOALA_DIGEST_ELEMS],
    ) -> [KoalaVal; KOALA_DIGEST_ELEMS] {
        acc_absorb_rounds(acc, leaf).1
    }

    /// Calcula el compromiso público determinista de `(public_root, receipt_ids)` que el AIR
    /// exige reproducir exactamente al final de la traza.
    pub(super) fn compute_public_receipts_commitment(
        root_elems: &[u32; KOALA_DIGEST_ELEMS],
        receipt_ids: &[Hash512],
    ) -> [KoalaVal; KOALA_DIGEST_ELEMS] {
        let mut acc = u32_to_koala8(root_elems);
        for rid in receipt_ids {
            let leaf = u32_to_koala8(&hash512_to_koala_digest(rid));
            acc = acc_absorb_step(&acc, &leaf);
        }
        acc
    }

    /// Construye los valores públicos `[root(8), receipts_commitment(8), batch_size(1), trace_len(1)]`.
    pub(super) fn build_public_values(
        root_elems: &[u32; KOALA_DIGEST_ELEMS],
        receipt_ids: &[Hash512],
        trace_len: usize,
    ) -> Vec<KoalaVal> {
        let root_f = u32_to_koala8(root_elems);
        let comm_f = compute_public_receipts_commitment(root_elems, receipt_ids);
        let mut pis = Vec::with_capacity(NUM_PUBLIC_VALUES);
        pis.extend_from_slice(&root_f);
        pis.extend_from_slice(&comm_f);
        pis.push(KoalaVal::from_u32(receipt_ids.len() as u32));
        pis.push(KoalaVal::from_u32(trace_len as u32));
        pis
    }

    /// Rellena una fila completa de la traza calculando todas las columnas auxiliares de las 8 rondas SPN.
    #[allow(clippy::too_many_arguments)]
    fn push_trace_row(
        values: &mut Vec<KoalaVal>,
        cur_u32: [u32; KOALA_DIGEST_ELEMS],
        sib_u32: [u32; KOALA_DIGEST_ELEMS],
        is_right: bool,
        is_step: bool,
        in_receipt: bool,
        is_start: bool,
        is_end: bool,
        count: u32,
        acc: [KoalaVal; KOALA_DIGEST_ELEMS],
    ) -> ([u32; KOALA_DIGEST_ELEMS], [KoalaVal; KOALA_DIGEST_ELEMS]) {
        let cur_f = u32_to_koala8(&cur_u32);
        let sib_f = u32_to_koala8(&sib_u32);
        let (acc_inter, acc_abs) = acc_absorb_rounds(&acc, &cur_f);

        let mut s0_u32 = [0u32; PERM_WIDTH];
        if is_right {
            s0_u32[..KOALA_DIGEST_ELEMS].copy_from_slice(&sib_u32);
            s0_u32[KOALA_DIGEST_ELEMS..].copy_from_slice(&cur_u32);
        } else {
            s0_u32[..KOALA_DIGEST_ELEMS].copy_from_slice(&cur_u32);
            s0_u32[KOALA_DIGEST_ELEMS..].copy_from_slice(&sib_u32);
        }

        let mut rounds_u32 = [[0u32; PERM_WIDTH]; NUM_PERM_ROUNDS];
        let mut st = s0_u32;
        for r in 0..NUM_PERM_ROUNDS {
            st = super::koala_perm_round_u32_with_domain(&st, r, is_start);
            rounds_u32[r] = st;
        }
        let mut parent_u32 = [0u32; KOALA_DIGEST_ELEMS];
        for j in 0..KOALA_DIGEST_ELEMS {
            let s = (rounds_u32[NUM_PERM_ROUNDS - 1][j] as u64) + (s0_u32[j] as u64);
            parent_u32[j] = (s % super::KOALA_PRIME) as u32;
        }

        values.extend_from_slice(&cur_f);
        values.extend_from_slice(&sib_f);
        values.push(if is_right { KoalaVal::ONE } else { KoalaVal::ZERO });
        values.push(if is_step { KoalaVal::ONE } else { KoalaVal::ZERO });
        values.push(if in_receipt { KoalaVal::ONE } else { KoalaVal::ZERO });
        values.push(if is_start { KoalaVal::ONE } else { KoalaVal::ZERO });
        values.push(if is_end { KoalaVal::ONE } else { KoalaVal::ZERO });
        values.push(KoalaVal::from_u32(count));
        values.extend_from_slice(&acc);
        for r in 0..(NUM_PERM_ROUNDS - 1) {
            values.extend_from_slice(&acc_inter[r]);
        }
        values.extend_from_slice(&acc_abs);
        for &v in &s0_u32 {
            values.push(KoalaVal::from_u32(v));
        }
        for r in 0..(NUM_PERM_ROUNDS - 1) {
            for &v in &rounds_u32[r] {
                values.push(KoalaVal::from_u32(v));
            }
        }
        for &v in &parent_u32 {
            values.push(KoalaVal::from_u32(v));
        }

        let next_acc = if is_start { acc_abs } else { acc };
        (parent_u32, next_acc)
    }

    /// Circuito AIR de Plonky3 sobre `KoalaBear` ($\mathbb{F}_{p^4}$) que verifica **in-circuit**
    /// los caminos Merkle completos de cada recibo del lote contra `public_outgoing_receipts_root`.
    pub(super) struct KoalaReceiptBatchAir;

    impl<F> BaseAir<F> for KoalaReceiptBatchAir {
        fn width(&self) -> usize {
            NUM_COLS
        }

        fn num_public_values(&self) -> usize {
            NUM_PUBLIC_VALUES
        }

        fn max_constraint_degree(&self) -> Option<usize> {
            Some(4)
        }
    }

    impl<AB: AirBuilder> Air<AB> for KoalaReceiptBatchAir {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let local: Vec<AB::Var> = main.current_slice().to_vec();
            let next: Vec<AB::Var> = main.next_slice().to_vec();
            let pis = builder.public_values();

            let pub_root: [AB::PublicVar; KOALA_DIGEST_ELEMS] = core::array::from_fn(|j| pis[j]);
            let pub_comm: [AB::PublicVar; KOALA_DIGEST_ELEMS] =
                core::array::from_fn(|j| pis[KOALA_DIGEST_ELEMS + j]);
            let pub_batch_size: AB::PublicVar = pis[KOALA_DIGEST_ELEMS * 2];

            let is_right: AB::Expr = local[COL_IS_RIGHT].clone().into();
            let is_step: AB::Expr = local[COL_IS_STEP].clone().into();
            let in_receipt: AB::Expr = local[COL_IN_RECEIPT].clone().into();
            let is_start: AB::Expr = local[COL_IS_START].clone().into();
            let is_end: AB::Expr = local[COL_IS_END].clone().into();
            let one = AB::Expr::ONE;

            // 1. Restricciones booleanas (grado 2)
            builder.assert_zero(is_right.clone() * (one.clone() - is_right.clone()));
            builder.assert_zero(is_step.clone() * (one.clone() - is_step.clone()));
            builder.assert_zero(in_receipt.clone() * (one.clone() - in_receipt.clone()));
            builder.assert_zero(is_start.clone() * (one.clone() - is_start.clone()));
            builder.assert_zero(is_end.clone() * (one.clone() - is_end.clone()));

            // 2. Selección left/right en s0[0..16] (grado 2)
            for j in 0..KOALA_DIGEST_ELEMS {
                let cur: AB::Expr = local[COL_CUR + j].clone().into();
                let sib: AB::Expr = local[COL_SIB + j].clone().into();
                let expected_left = cur.clone() + is_right.clone() * (sib.clone() - cur.clone());
                let expected_right = sib.clone() + is_right.clone() * (cur - sib);
                builder.assert_eq(local[COL_S0 + j].clone(), expected_left);
                builder.assert_eq(local[COL_S0 + KOALA_DIGEST_ELEMS + j].clone(), expected_right);
            }

            // 3. Permutación SPN 2-a-1 de 8 rondas completas in-circuit (grado 3)
            // Separación de dominio hoja/nodo inyectada en ronda 1 (tras S-box + MDS de ronda 0, AUD7-M01).
            for r in 0..NUM_PERM_ROUNDS {
                let in_offset = if r == 0 {
                    COL_S0
                } else {
                    COL_R1 + (r - 1) * PERM_WIDTH
                };
                let mut y: Vec<AB::Expr> = Vec::with_capacity(PERM_WIDTH);
                let mut sum = AB::Expr::ZERO;
                for j in 0..PERM_WIDTH {
                    let mut x = local[in_offset + j].clone()
                        + AB::Expr::from_u32(perm_round_constant(r, j));
                    if r == 1 {
                        x += is_start.clone() * AB::Expr::from_u32(super::perm_leaf_domain_delta(j));
                    }
                    let x3 = x.clone() * x.clone() * x;
                    sum += x3.clone();
                    y.push(x3);
                }
                if r + 1 < NUM_PERM_ROUNDS {
                    let out_offset = COL_R1 + r * PERM_WIDTH;
                    for j in 0..PERM_WIDTH {
                        let expected =
                            y[j].clone() * AB::Expr::from_u32(MDS_DIAG_16[j]) + sum.clone();
                        builder.assert_eq(local[out_offset + j].clone(), expected);
                    }
                } else {
                    // Última ronda: truncar a 8 elementos + feedforward Davies-Meyer (+ s0[0..8])
                    for j in 0..KOALA_DIGEST_ELEMS {
                        let expected = y[j].clone() * AB::Expr::from_u32(MDS_DIAG_16[j])
                            + sum.clone()
                            + local[COL_S0 + j].clone();
                        builder.assert_eq(local[COL_R8 + j].clone(), expected);
                    }
                }
            }

            // 4. Absorción del acumulador acc_absorbed[0..8] = 8 rondas SPN + Davies-Meyer (+ acc[j]) (grado 3)
            for r in 0..NUM_PERM_ROUNDS {
                let mut y: Vec<AB::Expr> = Vec::with_capacity(KOALA_DIGEST_ELEMS);
                let mut sum = AB::Expr::ZERO;
                for j in 0..KOALA_DIGEST_ELEMS {
                    let inp: AB::Expr = if r == 0 {
                        local[COL_ACC + j].clone() + local[COL_CUR + j].clone()
                    } else {
                        local[COL_ACC_R1 + (r - 1) * KOALA_DIGEST_ELEMS + j].clone().into()
                    };
                    let x = inp + AB::Expr::from_u32(super::acc_round_constant(r, j));
                    let x3 = x.clone() * x.clone() * x;
                    sum += x3.clone();
                    y.push(x3);
                }
                if r + 1 < NUM_PERM_ROUNDS {
                    let out_offset = COL_ACC_R1 + r * KOALA_DIGEST_ELEMS;
                    for j in 0..KOALA_DIGEST_ELEMS {
                        let expected = y[j].clone() * AB::Expr::from_u32(MDS_DIAG_8[j]) + sum.clone();
                        builder.assert_eq(local[out_offset + j].clone(), expected);
                    }
                } else {
                    for j in 0..KOALA_DIGEST_ELEMS {
                        let expected = y[j].clone() * AB::Expr::from_u32(MDS_DIAG_8[j])
                            + sum.clone()
                            + local[COL_ACC + j].clone();
                        builder.assert_eq(local[COL_ACC_ABS + j].clone(), expected);
                    }
                }
            }

            // 5. Invariantes por fila:
            //    - Si is_end == 1, cur DEBE igualar public_outgoing_receipts_root (grado 2).
            //    - Exclusión mutua: is_step * is_end == 0 (grado 2).
            //    - En padding (in_receipt == 0), is_step == is_start == is_end == 0 (grado 2).
            //    - Dentro de un recibo (in_receipt == 1) y antes del final (is_end == 0), is_step == 1 (grado 3).
            for j in 0..KOALA_DIGEST_ELEMS {
                let cur_e: AB::Expr = local[COL_CUR + j].clone().into();
                let root_e: AB::Expr = pub_root[j].into();
                builder.assert_zero(is_end.clone() * (cur_e - root_e));
            }
            builder.assert_zero(is_step.clone() * is_end.clone());
            // Prohibir recibos de profundidad 0 (is_start == 1 && is_end == 1), exigiendo al menos 1 paso Merkle
            builder.assert_zero(is_start.clone() * is_end.clone());
            builder.assert_zero((one.clone() - in_receipt.clone()) * is_step.clone());
            builder.assert_zero((one.clone() - in_receipt.clone()) * is_start.clone());
            builder.assert_zero((one.clone() - in_receipt.clone()) * is_end.clone());
            builder.assert_zero(
                in_receipt.clone() * (one.clone() - is_end.clone()) * (one.clone() - is_step.clone()),
            );

            // 6. Primera fila: arranca recibo #0 con acc == public_root y count == 0
            {
                let mut when_first = builder.when_first_row();
                when_first.assert_eq(local[COL_IN_RECEIPT].clone(), one.clone());
                when_first.assert_eq(local[COL_IS_START].clone(), one.clone());
                when_first.assert_zero(local[COL_COUNT].clone());
                for j in 0..KOALA_DIGEST_ELEMS {
                    when_first.assert_eq(local[COL_ACC + j].clone(), pub_root[j]);
                }
            }

            // 7. Transiciones entre fila i y fila i+1
            {
                let mut when_trans = builder.when_transition();
                let next_in_receipt: AB::Expr = next[COL_IN_RECEIPT].clone().into();
                let next_is_start: AB::Expr = next[COL_IS_START].clone().into();

                // Encadenamiento Merkle: si is_step == 1, next.cur == r8 (grado 2)
                for j in 0..KOALA_DIGEST_ELEMS {
                    when_trans.assert_zero(
                        is_step.clone()
                            * (next[COL_CUR + j].clone() - local[COL_R8 + j].clone()),
                    );
                }

                // Continuidad obligatoria hasta alcanzar is_end == 1 (grado 3)
                when_trans.assert_zero(
                    in_receipt.clone()
                        * (one.clone() - is_end.clone())
                        * (one.clone() - next_in_receipt.clone()),
                );
                when_trans.assert_zero(
                    in_receipt.clone() * (one.clone() - is_end.clone()) * next_is_start.clone(),
                );

                // Tras is_end == 1, si sigue otro recibo debe marcar next.is_start == 1 (grado 2)
                when_trans.assert_zero(
                    is_end.clone() * (next_is_start - next_in_receipt.clone()),
                );

                // Padding monótono: una vez in_receipt == 0, permanece 0 hasta la última fila (grado 2)
                when_trans.assert_zero((one.clone() - in_receipt.clone()) * next_in_receipt);

                // Actualización del acumulador acc y del contador de recibos (grado 2 / grado 1)
                for j in 0..KOALA_DIGEST_ELEMS {
                    let acc_cur: AB::Expr = local[COL_ACC + j].clone().into();
                    let acc_abs: AB::Expr = local[COL_ACC_ABS + j].clone().into();
                    let expected_next_acc =
                        acc_cur.clone() + is_start.clone() * (acc_abs - acc_cur);
                    when_trans.assert_eq(next[COL_ACC + j].clone(), expected_next_acc);
                }
                when_trans.assert_eq(
                    next[COL_COUNT].clone(),
                    local[COL_COUNT].clone() + is_start,
                );
            }

            // 8. Última fila: todos los recibos cerrados (in_receipt == 0), acc == pub_comm, count == pub_batch_size
            {
                let mut when_last = builder.when_last_row();
                when_last.assert_zero(local[COL_IN_RECEIPT].clone());
                when_last.assert_eq(local[COL_COUNT].clone(), pub_batch_size);
                for j in 0..KOALA_DIGEST_ELEMS {
                    when_last.assert_eq(local[COL_ACC + j].clone(), pub_comm[j]);
                }
            }
        }
    }

    /// Prover/Verifier STARK en `Plonky3 KoalaBear` ($\mathbb{F}_{p^4}$) con verificación Merkle **in-circuit**.
    pub struct ReceiptBatchAir;

    impl ReceiptBatchAir {
        /// Genera una única prueba STARK `ReceiptBatchStarkProof` demostrando **in-circuit** que cada
        /// `witness` en `witnesses` posee un camino Merkle válido hasta `outgoing_receipts_root`.
        pub fn prove_batch(
            outgoing_receipts_root: Hash512,
            witnesses: &[ReceiptInclusionWitness],
        ) -> Result<ReceiptBatchStarkProof, ZkError> {
            if witnesses.is_empty() {
                return Err(ZkError::InvalidSignature(
                    "El lote de testigos de recibos no puede estar vacío".into(),
                ));
            }
            if witnesses.len() > MAX_RECEIPT_BATCH_SIZE as usize {
                return Err(ZkError::InvalidSignature(
                    "El lote de testigos de recibos excede MAX_RECEIPT_BATCH_SIZE".into(),
                ));
            }
            let batch_size = u32::try_from(witnesses.len())
                .map_err(|_| ZkError::InvalidSignature("Lote de recibos excede u32".into()))?;
            let root_elems = hash512_to_koala_root(&outgoing_receipts_root)?;

            // Verificar testigos antes de construir la traza
            let mut receipt_ids = Vec::with_capacity(witnesses.len());
            let mut active_rows = 0usize;
            for (idx, w) in witnesses.iter().enumerate() {
                if !w.merkle_proof.verify(&outgoing_receipts_root, &w.receipt_id) {
                    return Err(ZkError::InvalidSignature(format!(
                        "MerkleProof KoalaBear inválida para recibo #{idx} contra outgoing_receipts_root"
                    )));
                }
                receipt_ids.push(w.receipt_id);
                // depth pasos + 1 fila frontera (cur == root)
                active_rows = active_rows
                    .checked_add(w.merkle_proof.siblings.len() + 1)
                    .ok_or_else(|| ZkError::InvalidSignature("Overflow en filas de traza".into()))?;
            }

            // Reservar al menos 1 fila de padding al final (para cerrar el último recibo y absorber acc)
            let trace_len = (active_rows + 1).next_power_of_two().max(MIN_RECEIPT_TRACE_LEN);
            if trace_len > MAX_RECEIPT_TRACE_LEN {
                return Err(ZkError::InvalidSignature(
                    "trace_len excede MAX_RECEIPT_TRACE_LEN en ReceiptBatchAir::prove_batch".into(),
                ));
            }
            let mut values = Vec::with_capacity(trace_len * NUM_COLS);
            let mut acc = u32_to_koala8(&root_elems);
            let mut count = 0u32;

            for w in witnesses {
                let mut cur = hash512_to_koala_digest(&w.receipt_id);
                let depth = w.merkle_proof.siblings.len();
                for step_idx in 0..depth {
                    let is_start = step_idx == 0;
                    let sib = w.merkle_proof.siblings[step_idx];
                    let is_right = w.merkle_proof.is_right[step_idx];
                    let (parent, next_acc) = push_trace_row(
                        &mut values,
                        cur,
                        sib,
                        is_right,
                        true,  // is_step
                        true,  // in_receipt
                        is_start,
                        false, // is_end
                        count,
                        acc,
                    );
                    if is_start {
                        count += 1;
                    }
                    acc = next_acc;
                    cur = parent;
                }
                // Fila frontera del recibo: cur == root_elems
                let is_start = depth == 0;
                let (_, next_acc) = push_trace_row(
                    &mut values,
                    cur,
                    [0u32; KOALA_DIGEST_ELEMS],
                    false,
                    false, // is_step
                    true,  // in_receipt
                    is_start,
                    true,  // is_end
                    count,
                    acc,
                );
                if is_start {
                    count += 1;
                }
                acc = next_acc;
            }

            // Filas de padding hasta trace_len
            let rows_written = values.len() / NUM_COLS;
            for _ in rows_written..trace_len {
                let (_, next_acc) = push_trace_row(
                    &mut values,
                    [0u32; KOALA_DIGEST_ELEMS],
                    [0u32; KOALA_DIGEST_ELEMS],
                    false,
                    false,
                    false,
                    false,
                    false,
                    count,
                    acc,
                );
                acc = next_acc;
            }

            let trace = RowMajorMatrix::new(values, NUM_COLS);
            let public_values = build_public_values(&root_elems, &receipt_ids, trace_len);

            let config = make_koala_config();
            let stark_proof = prove(&config, &KoalaReceiptBatchAir, trace, &public_values)
                .map_err(|e| {
                    ZkError::InvalidSignature(format!(
                        "Error generando prueba STARK Plonky3 de recibos: {e:?}"
                    ))
                })?;
            let proof_bytes = postcard::to_allocvec(&stark_proof).map_err(|e| {
                ZkError::Serialization(format!("Error serializando ReceiptBatchStarkProof: {e}"))
            })?;

            Ok(ReceiptBatchStarkProof {
                batch_size,
                trace_len,
                outgoing_receipts_root,
                proof_bytes,
            })
        }

        /// Verifica la prueba STARK `ReceiptBatchStarkProof` **in-circuit** contra `(outgoing_receipts_root, receipt_ids)`.
        pub fn verify_batch(
            outgoing_receipts_root: Hash512,
            receipt_ids: &[Hash512],
            proof: &ReceiptBatchStarkProof,
        ) -> Result<(), ZkError> {
            if receipt_ids.is_empty() {
                return Err(ZkError::InvalidSignature(
                    "La lista de receipt_ids no puede estar vacía".into(),
                ));
            }
            if proof.outgoing_receipts_root != outgoing_receipts_root {
                return Err(ZkError::InvalidSignature(
                    "outgoing_receipts_root de la prueba STARK no coincide con el anclaje".into(),
                ));
            }
            if receipt_ids.len() != proof.batch_size as usize {
                return Err(ZkError::InvalidSignature(
                    "Cantidad de recibos no coincide con batch_size de la prueba STARK".into(),
                ));
            }
            if !proof.trace_len.is_power_of_two()
                || !(MIN_RECEIPT_TRACE_LEN..=MAX_RECEIPT_TRACE_LEN).contains(&proof.trace_len)
            {
                return Err(ZkError::InvalidSignature(
                    "trace_len inválido en ReceiptBatchStarkProof".into(),
                ));
            }
            // Rechazar receipt_ids nulos o duplicados en el mismo lote (AUD4-C07 / A-03)
            let mut seen_ids = std::collections::HashSet::with_capacity(receipt_ids.len());
            for rid in receipt_ids {
                if rid.is_zero() {
                    return Err(ZkError::InvalidSignature(
                        "Hash512::ZERO prohibido como receipt_id en ReceiptBatchStarkProof".into(),
                    ));
                }
                if !seen_ids.insert(*rid) {
                    return Err(ZkError::InvalidSignature(
                        "receipt_id duplicado en lote de ReceiptBatchStarkProof".into(),
                    ));
                }
            }

            let root_elems = hash512_to_koala_root(&outgoing_receipts_root)?;
            let public_values = build_public_values(&root_elems, receipt_ids, proof.trace_len);

            let stark_proof: Proof<KoalaStarkConfig> = postcard::from_bytes(&proof.proof_bytes)
                .map_err(|e| {
                    ZkError::Serialization(format!(
                        "Error deserializando ReceiptBatchStarkProof: {e}"
                    ))
                })?;

            let config = make_koala_config();
            verify(&config, &KoalaReceiptBatchAir, &stark_proof, &public_values).map_err(|e| {
                ZkError::InvalidSignature(format!(
                    "Verificación STARK Plonky3 KoalaBear de recibos fallida: {e:?}"
                ))
            })
        }

        /// Helper interno de pruebas adversariales: intenta construir una prueba STARK saltándose
        /// la validación previa de testigos para verificar que el AIR rechaza recibos falsos.
        #[cfg(test)]
        pub(super) fn prove_adversarial_unchecked(
            outgoing_receipts_root: Hash512,
            forged_receipt_id: Hash512,
            fake_siblings: Vec<[u32; KOALA_DIGEST_ELEMS]>,
        ) -> ReceiptBatchStarkProof {
            let root_elems = hash512_to_koala_root(&outgoing_receipts_root).unwrap();
            let depth = fake_siblings.len();
            let trace_len = (depth + 2).next_power_of_two().max(16);
            let mut values = Vec::with_capacity(trace_len * NUM_COLS);
            let mut acc = u32_to_koala8(&root_elems);
            let mut count = 0u32;

            let mut cur = hash512_to_koala_digest(&forged_receipt_id);
            for (step_idx, sib) in fake_siblings.into_iter().enumerate() {
                let is_start = step_idx == 0;
                let (parent, next_acc) = push_trace_row(
                    &mut values,
                    cur,
                    sib,
                    false,
                    true,
                    true,
                    is_start,
                    false,
                    count,
                    acc,
                );
                if is_start {
                    count += 1;
                }
                acc = next_acc;
                cur = parent;
            }
            // El atacante intenta forzar la fila final (aunque `cur != root_elems`)
            let is_start = depth == 0;
            let (_, next_acc) = push_trace_row(
                &mut values,
                cur,
                [0u32; KOALA_DIGEST_ELEMS],
                false,
                false,
                true,
                is_start,
                true,
                count,
                acc,
            );
            if is_start {
                count += 1;
            }
            acc = next_acc;

            let rows_written = values.len() / NUM_COLS;
            for _ in rows_written..trace_len {
                let (_, next_acc) = push_trace_row(
                    &mut values,
                    [0u32; KOALA_DIGEST_ELEMS],
                    [0u32; KOALA_DIGEST_ELEMS],
                    false,
                    false,
                    false,
                    false,
                    false,
                    count,
                    acc,
                );
                acc = next_acc;
            }

            let trace = RowMajorMatrix::new(values, NUM_COLS);
            let public_values = build_public_values(&root_elems, &[forged_receipt_id], trace_len);
            let config = make_koala_config();
            let stark_proof = prove(&config, &KoalaReceiptBatchAir, trace, &public_values)
                .expect("prover genera bytes aunque restricciones no se satisfagan");
            let proof_bytes = postcard::to_allocvec(&stark_proof).unwrap();

            ReceiptBatchStarkProof {
                batch_size: 1,
                trace_len,
                outgoing_receipts_root,
                proof_bytes,
            }
        }
    }
}

#[cfg(feature = "plonky3-prover")]
pub use koala_receipt_air::ReceiptBatchAir;

#[cfg(all(test, feature = "plonky3-prover"))]
mod tests {
    use super::*;
    use rots_crypto_hash::hash512;

    #[test]
    fn test_plonky3_koalabear_receipt_batch_stark_prove_verify_and_tamper() {
        let all_receipts: Vec<Hash512> = (0..16u32)
            .map(|i| hash512(&i.to_le_bytes()))
            .collect();
        let selected_indices = vec![0, 3, 7, 12, 15];

        let (root, witnesses) =
            build_receipt_witnesses(&all_receipts, &selected_indices).expect("build witnesses");
        let selected_ids: Vec<Hash512> = witnesses.iter().map(|w| w.receipt_id).collect();

        // Probar en lote con Plonky3 KoalaBear (F_{p^4}) 100% in-circuit
        let proof = ReceiptBatchAir::prove_batch(root, &witnesses).expect("prove_batch");
        assert_eq!(proof.batch_size, 5);

        // Roundtrip binario
        let encoded = proof.to_bytes();
        let decoded = ReceiptBatchStarkProof::from_bytes(&encoded).expect("roundtrip");
        assert_eq!(proof, decoded);

        // Verificación exitosa
        ReceiptBatchAir::verify_batch(root, &selected_ids, &decoded).expect("verify_batch");

        // Rechazo ante alteración de un receipt_id
        let mut tampered_ids = selected_ids.clone();
        tampered_ids[2] = hash512(b"fake_receipt");
        assert!(ReceiptBatchAir::verify_batch(root, &tampered_ids, &decoded).is_err());

        // Rechazo ante alteración de outgoing_receipts_root
        let (other_root, _) =
            build_receipt_witnesses(&[hash512(b"other")], &[0]).expect("other root");
        assert!(ReceiptBatchAir::verify_batch(other_root, &selected_ids, &decoded).is_err());

        // Rechazo al intentar probar un testigo Merkle falso
        let mut bad_witnesses = witnesses;
        bad_witnesses[0].receipt_id = hash512(b"forged");
        assert!(ReceiptBatchAir::prove_batch(root, &bad_witnesses).is_err());
    }

    #[test]
    fn test_adversarial_forged_trace_absent_receipt_rejected_by_verify_batch() {
        // C-01: Un atacante construye manualmente una traza Plonky3 intentando demostrar
        // un `receipt_id` ausente en `outgoing_receipts_root` saltándose el chequeo previo.
        let all_receipts: Vec<Hash512> = (0..8u32)
            .map(|i| hash512(&i.to_le_bytes()))
            .collect();
        let (root, _) = build_receipt_witnesses(&all_receipts, &[0]).expect("build root");
        let absent_receipt = hash512(b"receipt_never_emitted_by_source_shard");

        // En modo debug Plonky3 aborta en `check_constraints` al detectar las 8 restricciones
        // `is_end * (cur[0..8] - pub_root[0..8]) == 0` violadas; en modo release genera una
        // prueba inválida que `verify_batch` debe rechazar igualmente.
        let forged_res = std::panic::catch_unwind(|| {
            ReceiptBatchAir::prove_adversarial_unchecked(
                root,
                absent_receipt,
                vec![[1u32; 8], [2u32; 8], [3u32; 8]],
            )
        });
        if let Ok(forged_proof) = forged_res {
            assert!(
                ReceiptBatchAir::verify_batch(root, &[absent_receipt], &forged_proof).is_err(),
                "verify_batch DEBE rechazar toda traza adversarial con un receipt_id ausente en outgoing_receipts_root"
            );
        }
    }

    #[test]
    fn test_aud7_m01_koala_merkle_leaf_domain_cannot_be_bypassed_linearly() {
        let sib = [10u32, 20, 30, 40, 50, 60, 70, 80];
        let cur = [1u32, 2, 3, 4, 5, 6, 7, 8];
        let mut shifted_sib = sib;
        shifted_sib[0] = (shifted_sib[0] + 1) % (KOALA_PRIME as u32);
        let node_out = koala_merkle_compress_with_domain(&sib, &cur, false);
        let leaf_same = koala_merkle_compress_with_domain(&sib, &cur, true);
        let leaf_shifted = koala_merkle_compress_with_domain(&shifted_sib, &cur, true);
        assert_ne!(node_out, leaf_same);
        assert_ne!(
            node_out, leaf_shifted,
            "AUD7-M01: Un desplazamiento lineal en sib[0] NO debe igualar la compresión hoja a nodo interno"
        );
    }

    #[test]
    fn test_aud7_m02_receipt_batch_stark_proof_bounds_enforced() {
        // batch_size == 0 rechazado
        let mut bad = vec![0u8; 84];
        bad[0..4].copy_from_slice(&RECEIPT_BATCH_STARK_MAGIC);
        bad[4..8].copy_from_slice(&0u32.to_le_bytes());
        bad[8..12].copy_from_slice(&16u32.to_le_bytes());
        bad[76..80].copy_from_slice(&4u32.to_le_bytes());
        assert!(ReceiptBatchStarkProof::from_bytes(&bad).is_err());

        // trace_len no potencia de 2 rechazado
        bad[4..8].copy_from_slice(&1u32.to_le_bytes());
        bad[8..12].copy_from_slice(&17u32.to_le_bytes());
        assert!(ReceiptBatchStarkProof::from_bytes(&bad).is_err());

        // proof_len > 4 MiB rechazado
        bad[8..12].copy_from_slice(&16u32.to_le_bytes());
        bad[76..80].copy_from_slice(&(5u32 * 1024 * 1024).to_le_bytes());
        assert!(ReceiptBatchStarkProof::from_bytes(&bad).is_err());
    }

    #[test]
    fn test_aud10_b03_receipt_batch_enforces_max_trace_len() {
        let root = Hash512::from_bytes([0x12; 64]);
        let rid = Hash512::from_bytes([0x34; 64]);

        // 1. verify_batch debe rechazar proof.trace_len > MAX_RECEIPT_TRACE_LEN
        let oversized_proof = ReceiptBatchStarkProof {
            batch_size: 1,
            trace_len: MAX_RECEIPT_TRACE_LEN * 2,
            outgoing_receipts_root: root,
            proof_bytes: vec![0u8; 8],
        };
        let verify_res = ReceiptBatchAir::verify_batch(root, &[rid], &oversized_proof);
        assert!(
            verify_res.is_err(),
            "AUD10-B03: verify_batch debe rechazar trace_len > MAX_RECEIPT_TRACE_LEN"
        );

        // 2. prove_batch debe rechazar lotes que excedan MAX_RECEIPT_BATCH_SIZE
        let fake_witness = ReceiptInclusionWitness {
            receipt_id: rid,
            merkle_proof: KoalaReceiptMerkleProof {
                siblings: vec![[1u32; KOALA_DIGEST_ELEMS]],
                is_right: vec![false],
            },
        };
        let oversized_batch = vec![fake_witness; (MAX_RECEIPT_BATCH_SIZE as usize) + 1];
        let prove_res = ReceiptBatchAir::prove_batch(root, &oversized_batch);
        assert!(
            prove_res.is_err(),
            "AUD10-B03: prove_batch debe rechazar lotes > MAX_RECEIPT_BATCH_SIZE"
        );
    }
}
