//! Circuito STARK `BatchSigAir` (DEEP-ALI sobre $\mathbb{F}_p / \mathbb{F}_{p^2}$) para agregación
//! masiva de firmas post-cuánticas `Poseidon2-WOTS+ / XMSS` en una sola prueba por bloque.
//!
//! ## Arquitectura compacta (2 filas por permutación Poseidon2, 98 columnas)
//! Cada permutación completa de Poseidon2 ($t = 12$, $R_F = 8$, $R_P = 22$) se ejecuta en
//! exactamente **2 filas** de la traza, manteniendo grado algebraico $\le 7$ por restricción
//! (grado $\le 8N - 8$ tras multiplicar por selectores, compatible con `DEEP_AIR_BLOWUP = 8`):
//! - **Fila par (`2k`, mitad 0):** aplica $M_E$, 4 rondas completas iniciales (`m1..m4`) y las
//!   22 rondas parciales (`p[0..22]`) dejando el estado intermedio en `s_next[0..12]`.
//! - **Fila impar (`2k+1`, mitad 1):** aplica las 4 rondas completas finales (`m1..m3` y salida
//!   `out = M_E((m3 + rc_term[3])^7)`) y enlaza `out` directamente con la siguiente etapa:
//!   - Siguiente paso de cadena WOTS+ (`s_next[0..4] = out[0..4]`)
//!   - Guardado en `carry[0..4]` al terminar cadena par
//!   - Absorción en esponja L-tree (`s_next = sponge + (carry || out)`)
//!   - Actualización de `sponge[0..12] = out[0..12]`
//!   - Subida Merkle XMSS izquierda/derecha (`s_next[0..4]` o `s_next[4..8] = out[0..4]`)
//!   - Frontera de raíz pública (`out[0..4] == pk_i.root`)

use crate::error::ZkError;
use crate::stark::air_deep::{
    prove_deep_air, verify_deep_air, DeepAirCircuit, DeepAirProof, DEEP_AIR_BLOWUP,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::stark::fri_ext2::parallel_threads;
use crate::stark::fri_ext2::StarkTranscript;
use crate::stark::goldilocks::{
    batch_lagrange_at_ext2, evaluate_coset_base, interpolate_domain, GoldilocksExt2,
    GoldilocksField,
};
use crate::stark::poseidon2::{
    apply_external_matrix_base, apply_external_matrix_ext2, apply_internal_matrix_base,
    apply_internal_matrix_ext2, poseidon2_constants, INTERNAL_DIAG_MINUS_1, POSEIDON2_PARTIAL_ROUNDS,
    POSEIDON2_WIDTH,
};
use crate::xmss::{
    digest_from_bytes, digest_to_bytes, wots_chain_step, wots_verify_target_sum_digits, XmssDigest,
    XmssPublicKey, XmssSignature, POSEIDON2_DOMAIN_XMSS_CHAIN, POSEIDON2_DOMAIN_XMSS_LTREE,
    POSEIDON2_DOMAIN_XMSS_MERKLE, WOTS_LEN, WOTS_MAX_STEP, WOTS_VERIFY_STEPS, XMSS_MAX_HEIGHT,
    XMSS_MIN_HEIGHT,
};

/// Disposición de las 98 columnas de `BatchSigAir`.
const COL_S: usize = 0; // 0..12   Estado Poseidon2 al inicio de cada media-permutación
const COL_M1: usize = 12; // 12..24  Tras ronda completa 0 (init o term)
const COL_M2: usize = 24; // 24..36  Tras ronda completa 1
const COL_M3: usize = 36; // 36..48  Tras ronda completa 2
const COL_M4: usize = 48; // 48..60  Tras ronda completa 3 (init)
const COL_P: usize = 60; // 60..82  Salidas S-box de las 22 rondas parciales
const COL_SPONGE: usize = 82; // 82..94  Estado persistente de la esponja L-tree
const COL_CARRY: usize = 94; // 94..98  Buffer de 4 limbs para el chunk WOTS+ par
const BATCH_SIG_NUM_COLS: usize = 98;
const BATCH_SIG_QUOTIENT_SEGMENTS: usize = 7;

/// Etiqueta de dominio del circuito `BatchSigAir` (`leanSig` Target-Sum WOTS + XMSS).
pub const DOMAIN_BATCH_SIG_AIR: &[u8] = b"ROTS-BATCH-XMSS-LEANSIG-AIR-V2";

/// Número exacto y constante de permutaciones Poseidon2 por firma XMSS de altura `height`
/// bajo el esquema Target-Sum (`leanSig`): `1 (L-tree init) + 176 (WOTS) + 32 (L-tree) + height`.
#[inline]
pub const fn batch_sig_perms_per_signature(height: u8) -> usize {
    1 + WOTS_VERIFY_STEPS + (WOTS_LEN / 2) + (height as usize)
}

/// Entrada pública de una firma dentro del lote agregado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchSigPublicItem {
    /// Clave pública XMSS del firmante (49 bytes).
    pub public_key: XmssPublicKey,
    /// Índice de hoja consumido (`0 .. 2^height - 1`).
    pub leaf_index: u32,
    /// Nonce de *grinding* Target-Sum (`sum(digits) == WOTS_TARGET_SUM`).
    pub msg_nonce: u32,
    /// Mensaje / sighash de 32 bytes (tx_id sin testigo) autorizado por esta firma.
    pub message_hash: [u8; 32],
}

/// Magia de 4 bytes que identifica una `BatchSignatureProof` generada por el estándar de producción
/// `Plonky3KoalaBearBackend` (31-bit KoalaBear $\mathbb{F}_{p^4}$ 124 bits).
pub const BATCH_SIG_PROOF_PLONKY3_MAGIC: [u8; 4] = *b"P3KB";

/// Carga útil de la prueba STARK agregada (estándar `Plonky3KoalaBear` o respaldo `NativeGoldilocks`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchProofPayload {
    /// Estándar de producción: Plonky3 sobre KoalaBear 31-bit ($\mathbb{F}_{p^4}$, 124 bits, AVX2/AVX-512/NEON).
    #[cfg(feature = "plonky3-prover")]
    Plonky3KoalaBear {
        trace_len: u64,
        proof_bytes: Vec<u8>,
    },
    /// Motor nativo propio sobre Goldilocks ($\mathbb{F}_{p^2}$, cero dependencias externas, `wasm32`).
    NativeGoldilocks(DeepAirProof),
}

/// Prueba STARK agregada para un lote de firmas `Poseidon2-XMSS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchSignatureProof {
    /// Número de firmas demostradas en el lote.
    pub batch_size: u32,
    /// Carga útil de la prueba STARK (estándar `Plonky3KoalaBear` en nodos de producción).
    pub payload: BatchProofPayload,
}

impl BatchSignatureProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.payload {
            #[cfg(feature = "plonky3-prover")]
            BatchProofPayload::Plonky3KoalaBear {
                trace_len,
                proof_bytes,
            } => {
                let mut out = Vec::with_capacity(20 + proof_bytes.len());
                out.extend_from_slice(&BATCH_SIG_PROOF_PLONKY3_MAGIC);
                out.extend_from_slice(&self.batch_size.to_le_bytes());
                out.extend_from_slice(&trace_len.to_le_bytes());
                out.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(proof_bytes);
                out
            }
            BatchProofPayload::NativeGoldilocks(deep_proof) => {
                let deep = deep_proof.to_bytes();
                let mut out = Vec::with_capacity(8 + deep.len());
                out.extend_from_slice(&self.batch_size.to_le_bytes());
                out.extend_from_slice(&(deep.len() as u32).to_le_bytes());
                out.extend_from_slice(&deep);
                out
            }
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        // R2-A03: Rechazar explícitamente cualquier payload P3KB desde la deserialización binaria
        // para impedir asignaciones de memoria o inyección por red/bloques.
        if bytes.len() >= 4 && bytes[0..4] == BATCH_SIG_PROOF_PLONKY3_MAGIC {
            return Err(ZkError::InvalidSignature(
                "BatchProofPayload::Plonky3KoalaBear rechazado en deserialización por seguridad (solo NativeGoldilocks)".into(),
            ));
        }

        if bytes.len() < 8 {
            return Err(ZkError::Serialization(
                "BatchSignatureProof truncada".into(),
            ));
        }
        let batch_size = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let deep_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        if batch_size == 0 || 8usize.checked_add(deep_len) != Some(bytes.len()) {
            return Err(ZkError::Serialization(
                "Longitud inválida en BatchSignatureProof".into(),
            ));
        }
        let deep_proof = DeepAirProof::from_bytes(&bytes[8..])?;
        Ok(Self {
            batch_size,
            payload: BatchProofPayload::NativeGoldilocks(deep_proof),
        })
    }
}

/// Acción de enlace al terminar una permutación Poseidon2 (en su fila impar `row = 2p + 1`).
#[derive(Clone, Copy, Debug)]
enum PermPostAction {
    /// Siguiente permutación continúa la cadena WOTS+: `s_next[0..4] == out[0..4]`.
    ChainContinue,
    /// Fin de cadena WOTS+ par: guardar `out[0..4]` en `carry_next[0..4]`.
    SaveCarry,
    /// Fin de cadena WOTS+ impar (pareja `2k, 2k+1`): absorber `carry || out` en `sponge`
    /// y depositar en `s_next[0..12]` para la permutación L-tree.
    AbsorbPairIntoLtree,
    /// Fin de la última cadena WOTS+ (índice 66, sin pareja): absorber `out` en `sponge[0..4]`
    /// y depositar en `s_next[0..12]` para la última permutación L-tree.
    AbsorbLastIntoLtree,
    /// Fin de permutación L-tree intermedia: guardar `out[0..12]` en `sponge_next[0..12]`.
    UpdateSponge,
    /// Fin de última permutación L-tree o nodo Merkle -> siguiente nodo Merkle (hijo izq o der).
    MerkleNext { is_right_child: bool },
    /// Fin de última permutación Merkle de la firma `item_idx`: `out[0..4] == expected_root`.
    CheckRoot { expected_root: XmssDigest },
}

/// Descriptor determinista de una permutación dentro del horario público del lote.
#[derive(Clone, Debug)]
struct ScheduledPerm {
    /// Fila par `2p` donde inicia esta permutación.
    row_even: usize,
    /// Restricciones de valor público fijo en columnas de `s[0..12]` en `row_even`
    /// (`Some(v)` obliga `s[col] == v` en `row_even`).
    fixed_s: [Option<GoldilocksField>; POSEIDON2_WIDTH],
    /// Acción a verificar al finalizar la permutación en `row_even + 1`.
    post: PermPostAction,
    /// Si es `true`, `carry_next == carry` en `row_even + 1`.
    keep_carry_on_odd: bool,
    /// Si es `true`, `sponge_next == sponge` en `row_even + 1`.
    keep_sponge_on_odd: bool,
    /// Si es `true`, `s[8..12] == sponge[8..12]` en `row_even` (integridad de capacidad L-tree).
    bind_ltree_cap_on_even: bool,
}

/// Plan determinista derivado únicamente de las entradas públicas `items`.
struct BatchSchedule {
    perms: Vec<ScheduledPerm>,
    trace_len: usize,
    useful_rows: usize,
}

impl BatchSchedule {
    fn build(items: &[BatchSigPublicItem]) -> Result<Self, ZkError> {
        if items.is_empty() {
            return Err(ZkError::InvalidSignature(
                "El lote STARK no puede estar vacío".into(),
            ));
        }

        let mut perms = Vec::with_capacity(items.len() * 230);
        let mut cur_row = 0usize;

        for item in items {
            let pk = &item.public_key;
            if !(XMSS_MIN_HEIGHT..=XMSS_MAX_HEIGHT).contains(&pk.height) {
                return Err(ZkError::InvalidSignature(
                    "Altura de árbol XMSS fuera de rango seguro en lote STARK".into(),
                ));
            }
            if item.leaf_index >= pk.max_signatures() {
                return Err(ZkError::InvalidSignature(
                    "Índice de hoja XMSS fuera de rango en lote STARK".into(),
                ));
            }
            let digits = wots_verify_target_sum_digits(
                &pk.root,
                pk.pub_seed,
                item.leaf_index,
                item.msg_nonce,
                &item.message_hash,
            )?;

            // 1. Permutación inicial de la esponja L-tree:
            //    s = [pub_seed(2), leaf_index, WOTS_LEN, 0,0,0,0, DOMAIN_LTREE(4)] -> guarda en sponge
            let mut fixed_ltree_init = [None; POSEIDON2_WIDTH];
            fixed_ltree_init[0] = Some(pk.pub_seed[0]);
            fixed_ltree_init[1] = Some(pk.pub_seed[1]);
            fixed_ltree_init[2] = Some(GoldilocksField::new(item.leaf_index as u64));
            fixed_ltree_init[3] = Some(GoldilocksField::new(WOTS_LEN as u64));
            for c in 4..8 {
                fixed_ltree_init[c] = Some(GoldilocksField::ZERO);
            }
            for c in 0..4 {
                fixed_ltree_init[8 + c] = Some(POSEIDON2_DOMAIN_XMSS_LTREE[c]);
            }
            perms.push(ScheduledPerm {
                row_even: cur_row,
                fixed_s: fixed_ltree_init,
                post: PermPostAction::UpdateSponge,
                keep_carry_on_odd: false,
                keep_sponge_on_odd: false,
                bind_ltree_cap_on_even: false,
            });
            cur_row += 2;

            // 2. Recorrer las 64 cadenas WOTS+ Target-Sum de a pares (2k, 2k+1) y absorber en L-tree.
            //    Total de pasos restantes en las 64 cadenas es exactamente constante (WOTS_VERIFY_STEPS = 176).
            let mut chain_idx = 0usize;
            while chain_idx < WOTS_LEN {
                let c_even = chain_idx;
                let d_even = digits[c_even];
                let rem_even = (WOTS_MAX_STEP as u8) - d_even;

                // Ejecutar pasos restantes de la cadena par `c_even`
                for step_off in 0..rem_even {
                    let step = d_even + step_off;
                    let mut fixed = [None; POSEIDON2_WIDTH];
                    fixed[4] = Some(pk.pub_seed[0]);
                    fixed[5] = Some(pk.pub_seed[1]);
                    fixed[6] = Some(GoldilocksField::new(item.leaf_index as u64));
                    fixed[7] = Some(GoldilocksField::new(((c_even as u64) << 8) | (step as u64)));
                    for d in 0..4 {
                        fixed[8 + d] = Some(POSEIDON2_DOMAIN_XMSS_CHAIN[d]);
                    }
                    let is_last = step_off + 1 == rem_even;
                    let is_final_unpaired = c_even + 1 == WOTS_LEN;
                    let post = if !is_last {
                        PermPostAction::ChainContinue
                    } else if is_final_unpaired {
                        PermPostAction::AbsorbLastIntoLtree
                    } else {
                        PermPostAction::SaveCarry
                    };
                    perms.push(ScheduledPerm {
                        row_even: cur_row,
                        fixed_s: fixed,
                        post,
                        keep_carry_on_odd: !matches!(
                            post,
                            PermPostAction::SaveCarry | PermPostAction::AbsorbLastIntoLtree
                        ),
                        keep_sponge_on_odd: true,
                        bind_ltree_cap_on_even: false,
                    });
                    cur_row += 2;
                }

                if c_even + 1 < WOTS_LEN {
                    let c_odd = c_even + 1;
                    let d_odd = digits[c_odd];
                    let rem_odd = (WOTS_MAX_STEP as u8) - d_odd;
                    let is_last_pair = c_odd + 1 == WOTS_LEN;

                    for step_off in 0..rem_odd {
                        let step = d_odd + step_off;
                        let mut fixed = [None; POSEIDON2_WIDTH];
                        fixed[4] = Some(pk.pub_seed[0]);
                        fixed[5] = Some(pk.pub_seed[1]);
                        fixed[6] = Some(GoldilocksField::new(item.leaf_index as u64));
                        fixed[7] = Some(GoldilocksField::new(((c_odd as u64) << 8) | (step as u64)));
                        for d in 0..4 {
                            fixed[8 + d] = Some(POSEIDON2_DOMAIN_XMSS_CHAIN[d]);
                        }
                        let is_last = step_off + 1 == rem_odd;
                        let post = if !is_last {
                            PermPostAction::ChainContinue
                        } else {
                            PermPostAction::AbsorbPairIntoLtree
                        };
                        perms.push(ScheduledPerm {
                            row_even: cur_row,
                            fixed_s: fixed,
                            post,
                            keep_carry_on_odd: true,
                            keep_sponge_on_odd: true,
                            bind_ltree_cap_on_even: false,
                        });
                        cur_row += 2;
                    }

                    if rem_odd == 0 && rem_even > 0 {
                        if let Some(last_p) = perms.last_mut() {
                            last_p.post = PermPostAction::AbsorbLastIntoLtree;
                        }
                    }

                    // Permutación L-tree para este par `(c_even, c_odd)`.
                    // Si es el último par (c_odd + 1 == WOTS_LEN), enlaza directamente a MerkleNext.
                    let ltree_post = if is_last_pair {
                        PermPostAction::MerkleNext {
                            is_right_child: (item.leaf_index & 1) == 1,
                        }
                    } else {
                        PermPostAction::UpdateSponge
                    };
                    perms.push(ScheduledPerm {
                        row_even: cur_row,
                        fixed_s: [None; POSEIDON2_WIDTH],
                        post: ltree_post,
                        keep_carry_on_odd: false,
                        keep_sponge_on_odd: false,
                        bind_ltree_cap_on_even: true,
                    });
                    cur_row += 2;
                    chain_idx += 2;
                } else {
                    let is_merkle_right = (item.leaf_index & 1) == 1;
                    perms.push(ScheduledPerm {
                        row_even: cur_row,
                        fixed_s: [None; POSEIDON2_WIDTH],
                        post: PermPostAction::MerkleNext {
                            is_right_child: is_merkle_right,
                        },
                        keep_carry_on_odd: false,
                        keep_sponge_on_odd: false,
                        bind_ltree_cap_on_even: true,
                    });
                    cur_row += 2;
                    chain_idx += 1;
                }
            }

            // 3. Ruta de autenticación Merkle XMSS (`height` permutaciones hasta `pk.root`)
            let height = pk.height as usize;
            for lvl in 0..height {
                let mut fixed = [None; POSEIDON2_WIDTH];
                for d in 0..4 {
                    fixed[8 + d] = Some(POSEIDON2_DOMAIN_XMSS_MERKLE[d]);
                }
                let post = if lvl + 1 < height {
                    let next_is_right = ((item.leaf_index >> (lvl + 1)) & 1) == 1;
                    PermPostAction::MerkleNext {
                        is_right_child: next_is_right,
                    }
                } else {
                    PermPostAction::CheckRoot {
                        expected_root: pk.root,
                    }
                };
                perms.push(ScheduledPerm {
                    row_even: cur_row,
                    fixed_s: fixed,
                    post,
                    keep_carry_on_odd: false,
                    keep_sponge_on_odd: false,
                    bind_ltree_cap_on_even: false,
                });
                cur_row += 2;
            }
        }

        // +1 fila final para que `s_next` en la última fila impar no haga wrap-around sobre fila 0
        let useful_rows = cur_row + 1;
        // Margen mínimo de filas de cegado ZK (>= 32 filas) y potencia de 2
        let trace_len = (useful_rows + 32).next_power_of_two().max(64);
        Ok(Self {
            perms,
            trace_len,
            useful_rows,
        })
    }
}

/// Rellena las 2 filas (`row_even`, `row_even + 1`) de una permutación Poseidon2 y devuelve la salida `out`.
fn fill_poseidon2_pair(
    trace: &mut [Vec<GoldilocksField>],
    row_even: usize,
    input: [GoldilocksField; POSEIDON2_WIDTH],
    sponge: [GoldilocksField; POSEIDON2_WIDTH],
    carry: [GoldilocksField; 4],
) -> [GoldilocksField; POSEIDON2_WIDTH] {
    let rc = poseidon2_constants();

    // Guardar estado inicial en row_even
    for c in 0..POSEIDON2_WIDTH {
        trace[COL_S + c][row_even] = input[c];
        trace[COL_SPONGE + c][row_even] = sponge[c];
        trace[COL_SPONGE + c][row_even + 1] = sponge[c];
    }
    for c in 0..4 {
        trace[COL_CARRY + c][row_even] = carry[c];
        trace[COL_CARRY + c][row_even + 1] = carry[c];
    }

    // --- Mitad 0 (row_even): M_E + 4 rondas completas iniciales + 22 rondas parciales ---
    let mut st = input;
    apply_external_matrix_base(&mut st);

    let m_cols = [COL_M1, COL_M2, COL_M3, COL_M4];
    for r in 0..4 {
        for c in 0..POSEIDON2_WIDTH {
            st[c] = (st[c] + rc.external_initial[r][c]).pow7();
        }
        apply_external_matrix_base(&mut st);
        for c in 0..POSEIDON2_WIDTH {
            trace[m_cols[r] + c][row_even] = st[c];
        }
    }

    for r in 0..POSEIDON2_PARTIAL_ROUNDS {
        let y = (st[0] + rc.internal[r]).pow7();
        trace[COL_P + r][row_even] = y;
        st[0] = y;
        apply_internal_matrix_base(&mut st);
    }

    // Guardar estado intermedio en row_even + 1
    let row_odd = row_even + 1;
    for c in 0..POSEIDON2_WIDTH {
        trace[COL_S + c][row_odd] = st[c];
    }

    // --- Mitad 1 (row_odd): 4 rondas completas finales ---
    for r in 0..4 {
        for c in 0..POSEIDON2_WIDTH {
            st[c] = (st[c] + rc.external_terminal[r][c]).pow7();
        }
        apply_external_matrix_base(&mut st);
        if r < 3 {
            for c in 0..POSEIDON2_WIDTH {
                trace[m_cols[r] + c][row_odd] = st[c];
            }
        }
    }

    st
}

/// Circuito AIR para verificar un lote de firmas `Poseidon2-XMSS`.
pub struct BatchSigAir {
    items: Vec<BatchSigPublicItem>,
    schedule: BatchSchedule,
}

impl BatchSigAir {
    pub fn new(items: Vec<BatchSigPublicItem>) -> Result<Self, ZkError> {
        let schedule = BatchSchedule::build(&items)?;
        Ok(Self { items, schedule })
    }

    /// Genera la tabla de traza completa (`98 × trace_len`) para las firmas del lote.
    fn build_trace(&self, signatures: &[XmssSignature]) -> Result<Vec<Vec<GoldilocksField>>, ZkError> {
        if signatures.len() != self.items.len() {
            return Err(ZkError::InvalidSignature(
                "Número de firmas no coincide con las entradas públicas del lote".into(),
            ));
        }

        let n = self.schedule.trace_len;
        let mut trace = vec![vec![GoldilocksField::ZERO; n]; BATCH_SIG_NUM_COLS];
        let mut perm_cursor = 0usize;

        for (item, sig) in self.items.iter().zip(signatures.iter()) {
            let pk = &item.public_key;
            if sig.leaf_index != item.leaf_index
                || sig.msg_nonce != item.msg_nonce
                || sig.auth_path.len() != pk.height as usize
            {
                return Err(ZkError::InvalidSignature(
                    "Firma XMSS inconsistente con su entrada pública".into(),
                ));
            }
            let digits = wots_verify_target_sum_digits(
                &pk.root,
                pk.pub_seed,
                item.leaf_index,
                item.msg_nonce,
                &item.message_hash,
            )?;

            // 1. Inicializar esponja L-tree
            let mut sponge = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
            let mut carry = [GoldilocksField::ZERO; 4];

            let mut ltree_init_in = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
            ltree_init_in[0..2].copy_from_slice(&pk.pub_seed);
            ltree_init_in[2] = GoldilocksField::new(item.leaf_index as u64);
            ltree_init_in[3] = GoldilocksField::new(WOTS_LEN as u64);
            ltree_init_in[8..12].copy_from_slice(&POSEIDON2_DOMAIN_XMSS_LTREE);

            let p_init = &self.schedule.perms[perm_cursor];
            sponge = fill_poseidon2_pair(&mut trace, p_init.row_even, ltree_init_in, sponge, carry);
            perm_cursor += 1;

            // 2. Cadenas WOTS+ + absorción L-tree
            let mut chain_idx = 0usize;
            while chain_idx < WOTS_LEN {
                let c_even = chain_idx;
                let d_even = digits[c_even];
                let rem_even = (WOTS_MAX_STEP as u8) - d_even;

                let mut val_even = sig.wots_sig[c_even];
                for step_off in 0..rem_even {
                    let step = d_even + step_off;
                    let mut st_in = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
                    st_in[0..4].copy_from_slice(&val_even);
                    st_in[4..6].copy_from_slice(&pk.pub_seed);
                    st_in[6] = GoldilocksField::new(item.leaf_index as u64);
                    st_in[7] = GoldilocksField::new(((c_even as u64) << 8) | (step as u64));
                    st_in[8..12].copy_from_slice(&POSEIDON2_DOMAIN_XMSS_CHAIN);

                    let p = &self.schedule.perms[perm_cursor];
                    let out = fill_poseidon2_pair(&mut trace, p.row_even, st_in, sponge, carry);
                    val_even = [out[0], out[1], out[2], out[3]];
                    debug_assert_eq!(
                        val_even,
                        wots_chain_step(
                            [st_in[0], st_in[1], st_in[2], st_in[3]],
                            pk.pub_seed,
                            item.leaf_index,
                            c_even as u16,
                            step
                        )
                    );
                    perm_cursor += 1;
                }
                carry = val_even;

                if c_even + 1 < WOTS_LEN {
                    let c_odd = c_even + 1;
                    let d_odd = digits[c_odd];
                    let rem_odd = (WOTS_MAX_STEP as u8) - d_odd;

                    let mut val_odd = sig.wots_sig[c_odd];
                    for step_off in 0..rem_odd {
                        let step = d_odd + step_off;
                        let mut st_in = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
                        st_in[0..4].copy_from_slice(&val_odd);
                        st_in[4..6].copy_from_slice(&pk.pub_seed);
                        st_in[6] = GoldilocksField::new(item.leaf_index as u64);
                        st_in[7] = GoldilocksField::new(((c_odd as u64) << 8) | (step as u64));
                        st_in[8..12].copy_from_slice(&POSEIDON2_DOMAIN_XMSS_CHAIN);

                        let p = &self.schedule.perms[perm_cursor];
                        let out = fill_poseidon2_pair(&mut trace, p.row_even, st_in, sponge, carry);
                        val_odd = [out[0], out[1], out[2], out[3]];
                        perm_cursor += 1;
                    }

                    // Absorber (val_even || val_odd) en sponge y permutar L-tree
                    let mut absorb_in = sponge;
                    for j in 0..4 {
                        absorb_in[j] = absorb_in[j] + val_even[j];
                        absorb_in[4 + j] = absorb_in[4 + j] + val_odd[j];
                    }
                    let p_lt = &self.schedule.perms[perm_cursor];
                    sponge = fill_poseidon2_pair(&mut trace, p_lt.row_even, absorb_in, sponge, carry);
                    perm_cursor += 1;
                    chain_idx += 2;
                } else {
                    // Última cadena (índice 66): absorber solo en sponge[0..4]
                    let mut absorb_in = sponge;
                    for j in 0..4 {
                        absorb_in[j] = absorb_in[j] + val_even[j];
                    }
                    let p_lt = &self.schedule.perms[perm_cursor];
                    sponge = fill_poseidon2_pair(&mut trace, p_lt.row_even, absorb_in, sponge, carry);
                    perm_cursor += 1;
                    chain_idx += 1;
                }
            }

            // 3. Ruta Merkle XMSS desde `leaf = sponge[0..4]` hasta `pk.root`
            let mut cur_node = [sponge[0], sponge[1], sponge[2], sponge[3]];
            let mut idx = item.leaf_index;
            for sib in &sig.auth_path {
                let mut m_in = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
                if idx & 1 == 0 {
                    m_in[0..4].copy_from_slice(&cur_node);
                    m_in[4..8].copy_from_slice(sib);
                } else {
                    m_in[0..4].copy_from_slice(sib);
                    m_in[4..8].copy_from_slice(&cur_node);
                }
                m_in[8..12].copy_from_slice(&POSEIDON2_DOMAIN_XMSS_MERKLE);

                let p_m = &self.schedule.perms[perm_cursor];
                let out = fill_poseidon2_pair(&mut trace, p_m.row_even, m_in, sponge, carry);
                cur_node = [out[0], out[1], out[2], out[3]];
                idx >>= 1;
                perm_cursor += 1;
            }

            if cur_node != pk.root {
                return Err(ZkError::InvalidSignature(
                    "Firma XMSS inválida al construir traza BatchSigAir".into(),
                ));
            }
        }

        // Asegurar que la fila `useful_rows - 1` tenga copia limpia del último estado
        debug_assert_eq!(perm_cursor, self.schedule.perms.len());
        Ok(trace)
    }

    /// Genera una prueba STARK agregada `BatchSignatureProof` usando `NativeGoldilocksBackend`,
    /// que verifica algebraicamente in-circuit todas las cadenas Poseidon2-WOTS+, el L-tree
    /// y la ruta Merkle XMSS. (`Plonky3KoalaBearBackend` está deshabilitado hasta implementar
    /// verificación WOTS+/XMSS completa in-circuit).
    pub fn prove(
        items: Vec<BatchSigPublicItem>,
        signatures: &[XmssSignature],
    ) -> Result<BatchSignatureProof, ZkError> {
        Self::prove_native_goldilocks(items, signatures)
    }

    /// Genera una prueba STARK agregada usando explícitamente el motor nativo Goldilocks ($\mathbb{F}_{p^2}$).
    pub fn prove_native_goldilocks(
        items: Vec<BatchSigPublicItem>,
        signatures: &[XmssSignature],
    ) -> Result<BatchSignatureProof, ZkError> {
        let batch_size = u32::try_from(items.len())
            .map_err(|_| ZkError::InvalidSignature("Lote STARK excede u32".into()))?;
        let circuit = Self::new(items)?;
        let trace = circuit.build_trace(signatures)?;
        let deep_proof = prove_deep_air(&circuit, &trace)?;
        Ok(BatchSignatureProof {
            batch_size,
            payload: BatchProofPayload::NativeGoldilocks(deep_proof),
        })
    }

    /// Verifica una prueba STARK agregada `BatchSignatureProof` contra sus entradas públicas,
    /// despachando automáticamente a `Plonky3KoalaBearBackend` o `NativeGoldilocksBackend`.
    pub fn verify(
        items: Vec<BatchSigPublicItem>,
        proof: &BatchSignatureProof,
    ) -> Result<(), ZkError> {
        if items.len() != proof.batch_size as usize {
            return Err(ZkError::InvalidSignature(
                "Tamaño del lote público no coincide con BatchSignatureProof".into(),
            ));
        }
        match &proof.payload {
            #[cfg(feature = "plonky3-prover")]
            BatchProofPayload::Plonky3KoalaBear { .. } => Err(ZkError::InvalidSignature(
                "Plonky3KoalaBear deshabilitado en producción: falta verificación WOTS+/XMSS in-circuit".into(),
            )),
            BatchProofPayload::NativeGoldilocks(deep_proof) => {
                let circuit = Self::new(items)?;
                verify_deep_air(&circuit, deep_proof)
            }
        }
    }
}

/// Evalúa el polinomio selector disperso `entries` sobre el coset LDE $g \cdot D$.
fn sparse_poly_coset(
    trace_len: usize,
    entries: &[(usize, GoldilocksField)],
    coset_shift: GoldilocksField,
) -> Vec<GoldilocksField> {
    if entries.is_empty() {
        return vec![GoldilocksField::ZERO; trace_len * DEEP_AIR_BLOWUP];
    }
    let mut evals = vec![GoldilocksField::ZERO; trace_len];
    for &(row, val) in entries {
        evals[row] = evals[row] + val;
    }
    let coeffs = interpolate_domain(&evals);
    evaluate_coset_base(&coeffs, trace_len * DEEP_AIR_BLOWUP, coset_shift)
}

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

/// Colección de selectores dispersos del circuito `BatchSigAir` (100% derivados de `schedule`).
struct BatchSelectors {
    sel_half0: Vec<(usize, GoldilocksField)>,
    sel_half1: Vec<(usize, GoldilocksField)>,
    sel_chain_cont: Vec<(usize, GoldilocksField)>,
    sel_save_carry: Vec<(usize, GoldilocksField)>,
    sel_absorb_pair: Vec<(usize, GoldilocksField)>,
    sel_absorb_last: Vec<(usize, GoldilocksField)>,
    sel_update_sponge: Vec<(usize, GoldilocksField)>,
    sel_merkle_left: Vec<(usize, GoldilocksField)>,
    sel_merkle_right: Vec<(usize, GoldilocksField)>,
    sel_check_root: Vec<(usize, GoldilocksField)>,
    target_root: [Vec<(usize, GoldilocksField)>; 4],
    sel_keep_carry: Vec<(usize, GoldilocksField)>,
    sel_keep_sponge: Vec<(usize, GoldilocksField)>,
    sel_bind_cap: Vec<(usize, GoldilocksField)>,
    sel_fixed_s: [Vec<(usize, GoldilocksField)>; POSEIDON2_WIDTH],
    val_fixed_s: [Vec<(usize, GoldilocksField)>; POSEIDON2_WIDTH],
}

impl BatchSelectors {
    fn from_schedule(sched: &BatchSchedule) -> Self {
        let mut s = Self {
            sel_half0: Vec::with_capacity(sched.perms.len()),
            sel_half1: Vec::with_capacity(sched.perms.len()),
            sel_chain_cont: Vec::new(),
            sel_save_carry: Vec::new(),
            sel_absorb_pair: Vec::new(),
            sel_absorb_last: Vec::new(),
            sel_update_sponge: Vec::new(),
            sel_merkle_left: Vec::new(),
            sel_merkle_right: Vec::new(),
            sel_check_root: Vec::new(),
            target_root: Default::default(),
            sel_keep_carry: Vec::new(),
            sel_keep_sponge: Vec::new(),
            sel_bind_cap: Vec::new(),
            sel_fixed_s: Default::default(),
            val_fixed_s: Default::default(),
        };

        let one = GoldilocksField::ONE;
        for p in &sched.perms {
            let re = p.row_even;
            let ro = re + 1;
            s.sel_half0.push((re, one));
            s.sel_half1.push((ro, one));

            // En la fila par `re`, `sponge` y `carry` siempre se copian a `ro`
            s.sel_keep_carry.push((re, one));
            s.sel_keep_sponge.push((re, one));
            if p.keep_carry_on_odd {
                s.sel_keep_carry.push((ro, one));
            }
            if p.keep_sponge_on_odd {
                s.sel_keep_sponge.push((ro, one));
            }
            if p.bind_ltree_cap_on_even {
                s.sel_bind_cap.push((re, one));
            }

            for col in 0..POSEIDON2_WIDTH {
                if let Some(v) = p.fixed_s[col] {
                    s.sel_fixed_s[col].push((re, one));
                    if v != GoldilocksField::ZERO {
                        s.val_fixed_s[col].push((re, v));
                    }
                }
            }

            match p.post {
                PermPostAction::ChainContinue => s.sel_chain_cont.push((ro, one)),
                PermPostAction::SaveCarry => s.sel_save_carry.push((ro, one)),
                PermPostAction::AbsorbPairIntoLtree => s.sel_absorb_pair.push((ro, one)),
                PermPostAction::AbsorbLastIntoLtree => s.sel_absorb_last.push((ro, one)),
                PermPostAction::UpdateSponge => s.sel_update_sponge.push((ro, one)),
                PermPostAction::MerkleNext { is_right_child } => {
                    if is_right_child {
                        s.sel_merkle_right.push((ro, one));
                    } else {
                        s.sel_merkle_left.push((ro, one));
                    }
                }
                PermPostAction::CheckRoot { expected_root } => {
                    s.sel_check_root.push((ro, one));
                    for j in 0..4 {
                        if expected_root[j] != GoldilocksField::ZERO {
                            s.target_root[j].push((ro, expected_root[j]));
                        }
                    }
                }
            }
        }
        s
    }
}

/// Evalúa todas las restricciones algebraicas de `BatchSigAir` en un único punto (genérico sobre
/// $\mathbb{F}_p$ convertido a $\mathbb{F}_{p^2}$, o directamente en $z \in \mathbb{F}_{p^2}$).
#[allow(clippy::too_many_arguments)]
fn eval_batch_sig_constraints_at_point(
    curr: &[GoldilocksExt2; BATCH_SIG_NUM_COLS],
    next: &[GoldilocksExt2; BATCH_SIG_NUM_COLS],
    sel_half0: GoldilocksExt2,
    sel_half1: GoldilocksExt2,
    sel_chain_cont: GoldilocksExt2,
    sel_save_carry: GoldilocksExt2,
    sel_absorb_pair: GoldilocksExt2,
    sel_absorb_last: GoldilocksExt2,
    sel_update_sponge: GoldilocksExt2,
    sel_merkle_left: GoldilocksExt2,
    sel_merkle_right: GoldilocksExt2,
    sel_check_root: GoldilocksExt2,
    target_root: &[GoldilocksExt2; 4],
    sel_keep_carry: GoldilocksExt2,
    sel_keep_sponge: GoldilocksExt2,
    sel_bind_cap: GoldilocksExt2,
    sel_fixed_s: &[GoldilocksExt2; POSEIDON2_WIDTH],
    val_fixed_s: &[GoldilocksExt2; POSEIDON2_WIDTH],
    alpha: GoldilocksExt2,
) -> GoldilocksExt2 {
    let rc = poseidon2_constants();
    let mut acc = GoldilocksExt2::ZERO;
    let mut alpha_pow = GoldilocksExt2::ONE;

    macro_rules! push_constraint {
        ($expr:expr) => {{
            acc = acc + alpha_pow * ($expr);
            alpha_pow = alpha_pow * alpha;
        }};
    }

    // --- 1. Mitad 0 (sel_half0): M_E + 4 rondas completas iniciales + 22 rondas parciales ---
    let mut st0: [GoldilocksExt2; POSEIDON2_WIDTH] = curr[COL_S..COL_S + 12].try_into().unwrap();
    apply_external_matrix_ext2(&mut st0);

    // Ronda inicial 0 -> m1
    for c in 0..POSEIDON2_WIDTH {
        st0[c] = (st0[c] + GoldilocksExt2::from_base(rc.external_initial[0][c])).pow7();
    }
    apply_external_matrix_ext2(&mut st0);
    for c in 0..POSEIDON2_WIDTH {
        push_constraint!(sel_half0 * (curr[COL_M1 + c] - st0[c]));
    }

    // Rondas iniciales 1, 2, 3 -> m2, m3, m4
    let m_src = [COL_M1, COL_M2, COL_M3];
    let m_dst = [COL_M2, COL_M3, COL_M4];
    for r in 0..3 {
        let mut st: [GoldilocksExt2; POSEIDON2_WIDTH] =
            curr[m_src[r]..m_src[r] + 12].try_into().unwrap();
        for c in 0..POSEIDON2_WIDTH {
            st[c] = (st[c] + GoldilocksExt2::from_base(rc.external_initial[r + 1][c])).pow7();
        }
        apply_external_matrix_ext2(&mut st);
        for c in 0..POSEIDON2_WIDTH {
            push_constraint!(sel_half0 * (curr[m_dst[r] + c] - st[c]));
        }
    }

    // 22 rondas parciales: m4 -> p[0..22] -> s_next
    let mut st_p: [GoldilocksExt2; POSEIDON2_WIDTH] =
        curr[COL_M4..COL_M4 + 12].try_into().unwrap();
    for r in 0..POSEIDON2_PARTIAL_ROUNDS {
        let sbox_out = (st_p[0] + GoldilocksExt2::from_base(rc.internal[r])).pow7();
        let p_col = curr[COL_P + r];
        push_constraint!(sel_half0 * (p_col - sbox_out));
        st_p[0] = p_col;
        // Aplicar M_I linealmente usando `p_col` (mantiene grado 1 en st_p!)
        let mut sum = GoldilocksExt2::ZERO;
        for &v in &st_p {
            sum = sum + v;
        }
        for c in 0..POSEIDON2_WIDTH {
            st_p[c] = st_p[c].mul_base(INTERNAL_DIAG_MINUS_1[c]) + sum;
        }
    }
    for c in 0..POSEIDON2_WIDTH {
        push_constraint!(sel_half0 * (next[COL_S + c] - st_p[c]));
    }

    // --- 2. Mitad 1 (sel_half1): 4 rondas completas finales ---
    let mut st1: [GoldilocksExt2; POSEIDON2_WIDTH] = curr[COL_S..COL_S + 12].try_into().unwrap();
    for c in 0..POSEIDON2_WIDTH {
        st1[c] = (st1[c] + GoldilocksExt2::from_base(rc.external_terminal[0][c])).pow7();
    }
    apply_external_matrix_ext2(&mut st1);
    for c in 0..POSEIDON2_WIDTH {
        push_constraint!(sel_half1 * (curr[COL_M1 + c] - st1[c]));
    }

    for r in 0..2 {
        let mut st: [GoldilocksExt2; POSEIDON2_WIDTH] =
            curr[m_src[r]..m_src[r] + 12].try_into().unwrap();
        for c in 0..POSEIDON2_WIDTH {
            st[c] = (st[c] + GoldilocksExt2::from_base(rc.external_terminal[r + 1][c])).pow7();
        }
        apply_external_matrix_ext2(&mut st);
        for c in 0..POSEIDON2_WIDTH {
            push_constraint!(sel_half1 * (curr[m_dst[r] + c] - st[c]));
        }
    }

    // Ronda final 3 -> `out` (grado 7 en m3)
    let mut out: [GoldilocksExt2; POSEIDON2_WIDTH] = curr[COL_M3..COL_M3 + 12].try_into().unwrap();
    for c in 0..POSEIDON2_WIDTH {
        out[c] = (out[c] + GoldilocksExt2::from_base(rc.external_terminal[3][c])).pow7();
    }
    apply_external_matrix_ext2(&mut out);

    // --- 3. Enlaces de salida `out` según `PermPostAction` ---
    // 3a. ChainContinue: s_next[0..4] == out[0..4]
    for j in 0..4 {
        push_constraint!(sel_chain_cont * (next[COL_S + j] - out[j]));
    }
    // 3b. SaveCarry: carry_next[0..4] == out[0..4]
    for j in 0..4 {
        push_constraint!(sel_save_carry * (next[COL_CARRY + j] - out[j]));
    }
    // 3c. AbsorbPairIntoLtree: s_next[0..4] == sponge[0..4] + carry[0..4],
    //     s_next[4..8] == sponge[4..8] + out[0..4], s_next[8..12] == sponge[8..12]
    for j in 0..4 {
        push_constraint!(
            sel_absorb_pair * (next[COL_S + j] - curr[COL_SPONGE + j] - curr[COL_CARRY + j])
        );
        push_constraint!(
            sel_absorb_pair * (next[COL_S + 4 + j] - curr[COL_SPONGE + 4 + j] - out[j])
        );
        push_constraint!(sel_absorb_pair * (next[COL_S + 8 + j] - curr[COL_SPONGE + 8 + j]));
    }
    // 3d. AbsorbLastIntoLtree: s_next[0..4] == sponge[0..4] + out[0..4],
    //     s_next[8..12] == sponge[8..12] (s_next[4..8] libre o igual a sponge[4..8] en cadena 66)
    for j in 0..4 {
        push_constraint!(sel_absorb_last * (next[COL_S + j] - curr[COL_SPONGE + j] - out[j]));
        push_constraint!(sel_absorb_last * (next[COL_S + 8 + j] - curr[COL_SPONGE + 8 + j]));
    }
    // 3e. UpdateSponge: sponge_next[0..12] == out[0..12]
    for c in 0..POSEIDON2_WIDTH {
        push_constraint!(sel_update_sponge * (next[COL_SPONGE + c] - out[c]));
    }
    // 3f. MerkleNext (izq / der)
    for j in 0..4 {
        push_constraint!(sel_merkle_left * (next[COL_S + j] - out[j]));
        push_constraint!(sel_merkle_right * (next[COL_S + 4 + j] - out[j]));
    }
    // 3g. CheckRoot: out[0..4] == target_root[0..4]
    for j in 0..4 {
        push_constraint!(sel_check_root * (out[j] - target_root[j]));
    }

    // --- 4. Preservación de `carry`, `sponge` y capacidad L-tree ---
    for j in 0..4 {
        push_constraint!(sel_keep_carry * (next[COL_CARRY + j] - curr[COL_CARRY + j]));
    }
    for c in 0..POSEIDON2_WIDTH {
        push_constraint!(sel_keep_sponge * (next[COL_SPONGE + c] - curr[COL_SPONGE + c]));
    }
    for j in 0..4 {
        push_constraint!(sel_bind_cap * (curr[COL_S + 8 + j] - curr[COL_SPONGE + 8 + j]));
    }

    // --- 5. Valores públicos fijados en `s[0..12]` (dominios, pub_seed, leaf_index, step) ---
    for c in 0..POSEIDON2_WIDTH {
        push_constraint!(sel_fixed_s[c] * (curr[COL_S + c] - val_fixed_s[c]));
    }

    let _ = apply_internal_matrix_ext2;
    acc
}

impl DeepAirCircuit for BatchSigAir {
    fn domain_tag(&self) -> &'static [u8] {
        DOMAIN_BATCH_SIG_AIR
    }

    fn num_cols(&self) -> usize {
        BATCH_SIG_NUM_COLS
    }

    fn trace_len(&self) -> usize {
        self.schedule.trace_len
    }

    fn num_quotient_segments(&self) -> usize {
        BATCH_SIG_QUOTIENT_SEGMENTS
    }

    fn absorb_public_inputs(&self, transcript: &mut StarkTranscript) {
        transcript.absorb_u64(b"batch_sig_count", self.items.len() as u64);
        for item in &self.items {
            transcript.absorb_bytes(b"xmss_pk", &item.public_key.to_bytes());
            transcript.absorb_u64(b"xmss_leaf_idx", item.leaf_index as u64);
            transcript.absorb_u64(b"xmss_msg_nonce", item.msg_nonce as u64);
            transcript.absorb_bytes(b"xmss_msg", &item.message_hash);
        }
    }

    fn eval_constraints_on_coset(
        &self,
        trace_lde: &[Vec<GoldilocksField>],
        alpha: GoldilocksExt2,
        coset_shift: GoldilocksField,
    ) -> Vec<GoldilocksExt2> {
        let n = self.schedule.trace_len;
        let lde_len = n * DEEP_AIR_BLOWUP;
        let sels = BatchSelectors::from_schedule(&self.schedule);

        // Expandir todos los selectores dispersos al coset LDE (en paralelo)
        let mut all_entries: Vec<&[(usize, GoldilocksField)]> = Vec::with_capacity(41);
        all_entries.push(&sels.sel_half0);
        all_entries.push(&sels.sel_half1);
        all_entries.push(&sels.sel_chain_cont);
        all_entries.push(&sels.sel_save_carry);
        all_entries.push(&sels.sel_absorb_pair);
        all_entries.push(&sels.sel_absorb_last);
        all_entries.push(&sels.sel_update_sponge);
        all_entries.push(&sels.sel_merkle_left);
        all_entries.push(&sels.sel_merkle_right);
        all_entries.push(&sels.sel_check_root);
        for j in 0..4 {
            all_entries.push(&sels.target_root[j]);
        }
        all_entries.push(&sels.sel_keep_carry);
        all_entries.push(&sels.sel_keep_sponge);
        all_entries.push(&sels.sel_bind_cap);
        for c in 0..POSEIDON2_WIDTH {
            all_entries.push(&sels.sel_fixed_s[c]);
        }
        for c in 0..POSEIDON2_WIDTH {
            all_entries.push(&sels.val_fixed_s[c]);
        }

        #[cfg(not(target_arch = "wasm32"))]
        let threads = parallel_threads();
        #[cfg(not(target_arch = "wasm32"))]
        let poly_ldes: Vec<Vec<GoldilocksField>> = {
            let num_polys = all_entries.len();
            if threads > 1 {
                let chunk = num_polys.div_ceil(threads);
                let mut out = vec![Vec::new(); num_polys];
                std::thread::scope(|s| {
                    for (t_idx, dst_chunk) in out.chunks_mut(chunk).enumerate() {
                        let start = t_idx * chunk;
                        let entries_slice = &all_entries[start..start + dst_chunk.len()];
                        s.spawn(move || {
                            for (dst, entries) in dst_chunk.iter_mut().zip(entries_slice.iter()) {
                                *dst = sparse_poly_coset(n, entries, coset_shift);
                            }
                        });
                    }
                });
                out
            } else {
                all_entries
                    .iter()
                    .map(|e| sparse_poly_coset(n, e, coset_shift))
                    .collect()
            }
        };
        #[cfg(target_arch = "wasm32")]
        let poly_ldes: Vec<Vec<GoldilocksField>> = all_entries
            .iter()
            .map(|e| sparse_poly_coset(n, e, coset_shift))
            .collect();

        let eval_row = |i: usize| -> GoldilocksExt2 {
            let next_i = (i + DEEP_AIR_BLOWUP) % lde_len;
            let mut curr = [GoldilocksExt2::ZERO; BATCH_SIG_NUM_COLS];
            let mut next = [GoldilocksExt2::ZERO; BATCH_SIG_NUM_COLS];
            for col in 0..BATCH_SIG_NUM_COLS {
                curr[col] = GoldilocksExt2::from_base(trace_lde[col][i]);
                next[col] = GoldilocksExt2::from_base(trace_lde[col][next_i]);
            }
            let target_root = [
                GoldilocksExt2::from_base(poly_ldes[10][i]),
                GoldilocksExt2::from_base(poly_ldes[11][i]),
                GoldilocksExt2::from_base(poly_ldes[12][i]),
                GoldilocksExt2::from_base(poly_ldes[13][i]),
            ];
            let mut sel_fixed_s = [GoldilocksExt2::ZERO; POSEIDON2_WIDTH];
            let mut val_fixed_s = [GoldilocksExt2::ZERO; POSEIDON2_WIDTH];
            for c in 0..POSEIDON2_WIDTH {
                sel_fixed_s[c] = GoldilocksExt2::from_base(poly_ldes[17 + c][i]);
                val_fixed_s[c] = GoldilocksExt2::from_base(poly_ldes[29 + c][i]);
            }

            eval_batch_sig_constraints_at_point(
                &curr,
                &next,
                GoldilocksExt2::from_base(poly_ldes[0][i]),
                GoldilocksExt2::from_base(poly_ldes[1][i]),
                GoldilocksExt2::from_base(poly_ldes[2][i]),
                GoldilocksExt2::from_base(poly_ldes[3][i]),
                GoldilocksExt2::from_base(poly_ldes[4][i]),
                GoldilocksExt2::from_base(poly_ldes[5][i]),
                GoldilocksExt2::from_base(poly_ldes[6][i]),
                GoldilocksExt2::from_base(poly_ldes[7][i]),
                GoldilocksExt2::from_base(poly_ldes[8][i]),
                GoldilocksExt2::from_base(poly_ldes[9][i]),
                &target_root,
                GoldilocksExt2::from_base(poly_ldes[14][i]),
                GoldilocksExt2::from_base(poly_ldes[15][i]),
                GoldilocksExt2::from_base(poly_ldes[16][i]),
                &sel_fixed_s,
                &val_fixed_s,
                alpha,
            )
        };

        let mut out = vec![GoldilocksExt2::ZERO; lde_len];
        #[cfg(not(target_arch = "wasm32"))]
        if threads > 1 && lde_len >= 1024 {
            let chunk = lde_len.div_ceil(threads);
            std::thread::scope(|s| {
                for (t_idx, dst_chunk) in out.chunks_mut(chunk).enumerate() {
                    let start = t_idx * chunk;
                    let f = &eval_row;
                    s.spawn(move || {
                        for (local_i, dst) in dst_chunk.iter_mut().enumerate() {
                            *dst = f(start + local_i);
                        }
                    });
                }
            });
        } else {
            for (i, dst) in out.iter_mut().enumerate() {
                *dst = eval_row(i);
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            for (i, dst) in out.iter_mut().enumerate() {
                *dst = eval_row(i);
            }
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
        let n = self.schedule.trace_len;
        let z_h = z.pow(n as u64) - GoldilocksExt2::ONE;
        let lagrange = batch_lagrange_at_ext2(z, z_h, n, self.schedule.useful_rows)
            .expect("Punto OOD z pertenece a H");
        let sels = BatchSelectors::from_schedule(&self.schedule);

        let curr_arr: [GoldilocksExt2; BATCH_SIG_NUM_COLS] = curr.try_into().unwrap();
        let next_arr: [GoldilocksExt2; BATCH_SIG_NUM_COLS] = next.try_into().unwrap();

        let target_root = [
            sparse_from_lagrange(&lagrange, &sels.target_root[0]),
            sparse_from_lagrange(&lagrange, &sels.target_root[1]),
            sparse_from_lagrange(&lagrange, &sels.target_root[2]),
            sparse_from_lagrange(&lagrange, &sels.target_root[3]),
        ];
        let mut sel_fixed_s = [GoldilocksExt2::ZERO; POSEIDON2_WIDTH];
        let mut val_fixed_s = [GoldilocksExt2::ZERO; POSEIDON2_WIDTH];
        for c in 0..POSEIDON2_WIDTH {
            sel_fixed_s[c] = sparse_from_lagrange(&lagrange, &sels.sel_fixed_s[c]);
            val_fixed_s[c] = sparse_from_lagrange(&lagrange, &sels.val_fixed_s[c]);
        }

        eval_batch_sig_constraints_at_point(
            &curr_arr,
            &next_arr,
            sparse_from_lagrange(&lagrange, &sels.sel_half0),
            sparse_from_lagrange(&lagrange, &sels.sel_half1),
            sparse_from_lagrange(&lagrange, &sels.sel_chain_cont),
            sparse_from_lagrange(&lagrange, &sels.sel_save_carry),
            sparse_from_lagrange(&lagrange, &sels.sel_absorb_pair),
            sparse_from_lagrange(&lagrange, &sels.sel_absorb_last),
            sparse_from_lagrange(&lagrange, &sels.sel_update_sponge),
            sparse_from_lagrange(&lagrange, &sels.sel_merkle_left),
            sparse_from_lagrange(&lagrange, &sels.sel_merkle_right),
            sparse_from_lagrange(&lagrange, &sels.sel_check_root),
            &target_root,
            sparse_from_lagrange(&lagrange, &sels.sel_keep_carry),
            sparse_from_lagrange(&lagrange, &sels.sel_keep_sponge),
            sparse_from_lagrange(&lagrange, &sels.sel_bind_cap),
            &sel_fixed_s,
            &val_fixed_s,
            alpha,
        )
    }
}

/// Re-export conveniente para serialización de digests si se requiere desde crates superiores.
pub fn batch_sig_digest_roundtrip_check(d: &XmssDigest) -> Result<XmssDigest, ZkError> {
    digest_from_bytes(&digest_to_bytes(d))
}
