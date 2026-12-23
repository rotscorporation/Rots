//! Esquema de firma post-cuántico STARK-friendly: **Poseidon2-WOTS+ Target-Sum (`leanSig`) / XMSS**
//! sobre Goldilocks ($\mathbb{F}_p$).
//!
//! Diseñado específicamente para agregación masiva de firmas en `BatchSigAir` (DEEP-ALI):
//! - 100 % basado en funciones hash `Poseidon2` sobre `GoldilocksField` ($t = 12$, $r = 8$, $c = 4$).
//! - Cero curvas elípticas, cero aritmética modular incompatible con circuitos STARK.
//! - Codificación incomparable *Target-Sum* (`leanSig`, inspirada en Ethereum Lean Consensus):
//!   $w = 8$ (3 bits por dígito, pasos en `0..=7`), `WOTS_LEN = 64` cadenas, sin cadenas de checksum.
//!   El firmante realiza un *grinding* ligero sobre `msg_nonce: u32` hasta cumplir
//!   $\sum_{i=0}^{63} m_i = S_{\text{target}} = 272$ (~1.418 intentos promedio, < 1 ms en `--release`).
//! - Número exacto y **constante** de pasos de verificación WOTS+: $64 \times 7 - 272 = 176$
//!   (+ 33 L-tree + $H$ Merkle = **221 permutaciones Poseidon2** totales para $H = 12$, ~2,5× menos que WOTS clásico).
//! - Seguridad post-cuántica: espacio de palabras código válidas $> 2^{181} \gg 2^{128}$.
//! - Clave pública compacta (`49 bytes`: raíz Merkle de 32 B + `pub_seed` de 16 B + altura de 1 B).
//! - Stateful: cada firma consume un índice de hoja irrepetible (`next_index`), protegido contra reutilización.

use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

use crate::error::ZkError;
use crate::stark::fri_ext2::parallel_threads;
use crate::stark::goldilocks::GoldilocksField;
use crate::stark::poseidon2::{poseidon2_permute, POSEIDON2_WIDTH};

/// Base Winternitz $w = 8$ (3 bits por dígito, pasos en `0..=7`).
pub const WOTS_W: usize = 8;
/// Máximo número de pasos por cadena Winternitz ($w - 1 = 7$).
pub const WOTS_MAX_STEP: usize = WOTS_W - 1;
/// Total de cadenas WOTS+ *Target-Sum* por firma (sin cadenas de checksum).
pub const WOTS_LEN: usize = 64;
/// Suma exacta exigida $\sum_{i=0}^{63} m_i = S_{\text{target}}$ (codificación incomparable `leanSig`).
///
/// Con $L = 64, w = 8$: media $\mu = 224$, $\sigma \approx 18,33$, $S_{\text{target}} = 264$:
/// - Pasos de verificación WOTS+ constantes: $64 \times 7 - 264 = 184$.
/// - Permutaciones totales en `BatchSigAir` ($H = 12$): $1 + 184 + 32 + 12 = 229$.
/// - Entropía exacta del espacio válido: $> 183$ bits ($\ge 128$ bits post-cuánticos).
/// - Grinding promedio en billetera: ~500 intentos (< 2 ms en `--release`).
pub const WOTS_TARGET_SUM: u32 = 264;
/// Número exacto y constante de permutaciones de cadena WOTS+ que ejecuta el verificador por firma.
pub const WOTS_VERIFY_STEPS: usize = WOTS_LEN * WOTS_MAX_STEP - (WOTS_TARGET_SUM as usize); // 184

/// Altura mínima y máxima soportada para árboles Merkle XMSS.
pub const XMSS_MIN_HEIGHT: u8 = 2;
pub const XMSS_MAX_HEIGHT: u8 = 16;
/// Altura por defecto para pagos rápidos (4.096 firmas por clave pública).
pub const XMSS_DEFAULT_HEIGHT: u8 = 12;

/// Elemento de 256 bits en formato nativo Goldilocks (4 elementos de 64 bits).
pub type XmssDigest = [GoldilocksField; 4];
/// Semilla pública de 128 bits (2 elementos Goldilocks) para domain-separation anti-multi-target.
pub type XmssPubSeed = [GoldilocksField; 2];

/// Dominio Poseidon2 para derivación PRF de claves secretas de cadena WOTS+.
pub const POSEIDON2_DOMAIN_XMSS_PRF: [GoldilocksField; 4] = [
    GoldilocksField(0x524F_5453_584D_5353), // "ROTSXMSS"
    GoldilocksField(0x5052_465F_574F_5453), // "PRF_WOTS"
    GoldilocksField(0x474F_4C44_494C_4F43), // "GOLDILOC"
    GoldilocksField(0x4B53_5A4B_5051_4310), // "KSZKPQC\x10"
];

/// Dominio Poseidon2 para cada paso de cadena WOTS+.
pub const POSEIDON2_DOMAIN_XMSS_CHAIN: [GoldilocksField; 4] = [
    GoldilocksField(0x524F_5453_584D_5353), // "ROTSXMSS"
    GoldilocksField(0x4348_4149_4E5F_5631), // "CHAIN_V1"
    GoldilocksField(0x474F_4C44_494C_4F43), // "GOLDILOC"
    GoldilocksField(0x4B53_5A4B_5051_4311), // "KSZKPQC\x11"
];

/// Dominio Poseidon2 para compresión esponja L-tree de los 67 chunks públicos WOTS+ a 1 hoja.
pub const POSEIDON2_DOMAIN_XMSS_LTREE: [GoldilocksField; 4] = [
    GoldilocksField(0x524F_5453_584D_5353), // "ROTSXMSS"
    GoldilocksField(0x4C54_5245_455F_5631), // "LTREE_V1"
    GoldilocksField(0x474F_4C44_494C_4F43), // "GOLDILOC"
    GoldilocksField(0x4B53_5A4B_5051_4312), // "KSZKPQC\x12"
];

/// Dominio Poseidon2 para compresión 2-a-1 de nodos internos del árbol Merkle XMSS.
pub const POSEIDON2_DOMAIN_XMSS_MERKLE: [GoldilocksField; 4] = [
    GoldilocksField(0x524F_5453_584D_5353), // "ROTSXMSS"
    GoldilocksField(0x4D45_524B_4C45_5631), // "MERKLE_1"
    GoldilocksField(0x474F_4C44_494C_4F43), // "GOLDILOC"
    GoldilocksField(0x4B53_5A4B_5051_4313), // "KSZKPQC\x13"
];

/// Dominio Poseidon2 para hasheo de mensaje ligado a `(pk_root, pub_seed, leaf_index)`.
pub const POSEIDON2_DOMAIN_XMSS_MSG: [GoldilocksField; 4] = [
    GoldilocksField(0x524F_5453_584D_5353), // "ROTSXMSS"
    GoldilocksField(0x4D53_4748_4153_4831), // "MSGHASH1"
    GoldilocksField(0x474F_4C44_494C_4F43), // "GOLDILOC"
    GoldilocksField(0x4B53_5A4B_5051_4314), // "KSZKPQC\x14"
];

/// Convierte 4 `GoldilocksField` a 32 bytes little-endian.
#[inline]
pub fn digest_to_bytes(d: &XmssDigest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&d[i].to_le_bytes());
    }
    out
}

/// Parsea 32 bytes little-endian a 4 `GoldilocksField` validando canonicidad (`< p`).
#[inline]
pub fn digest_from_bytes(bytes: &[u8; 32]) -> Result<XmssDigest, ZkError> {
    let mut out = [GoldilocksField::ZERO; 4];
    for i in 0..4 {
        let chunk: [u8; 8] = bytes[i * 8..(i + 1) * 8].try_into().unwrap();
        out[i] = GoldilocksField::try_from_le_bytes(&chunk)?;
    }
    Ok(out)
}

/// Un paso elemental de la cadena WOTS+ sobre Poseidon2 (1 permutación).
///
/// Estado inicial:
/// - `s[0..4]` = valor actual del nodo de cadena
/// - `s[4..6]` = `pub_seed`
/// - `s[6]`    = `leaf_index`
/// - `s[7]`    = `(chain_idx << 8) | step_idx`
/// - `s[8..12]` = `POSEIDON2_DOMAIN_XMSS_CHAIN`
#[inline]
pub fn wots_chain_step(
    current: XmssDigest,
    pub_seed: XmssPubSeed,
    leaf_index: u32,
    chain_idx: u16,
    step_idx: u8,
) -> XmssDigest {
    let mut state = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
    state[0..4].copy_from_slice(&current);
    state[4..6].copy_from_slice(&pub_seed);
    state[6] = GoldilocksField::new(leaf_index as u64);
    state[7] = GoldilocksField::new(((chain_idx as u64) << 8) | (step_idx as u64));
    state[8..12].copy_from_slice(&POSEIDON2_DOMAIN_XMSS_CHAIN);
    crate::stark::poseidon2::poseidon2_permute_zeroized(&mut state);
    let out = [state[0], state[1], state[2], state[3]];
    // AUD6-B01: Zeroizar estado secreto Poseidon2 en stack antes de retornar
    for limb in &mut state {
        limb.0.zeroize();
    }
    out
}

/// Avanza una cadena WOTS+ desde `start_step` durante `steps` pasos.
#[inline]
pub fn wots_chain(
    mut val: XmssDigest,
    pub_seed: XmssPubSeed,
    leaf_index: u32,
    chain_idx: u16,
    start_step: u8,
    steps: u8,
) -> XmssDigest {
    for s in 0..steps {
        val = wots_chain_step(val, pub_seed, leaf_index, chain_idx, start_step + s);
    }
    val
}

/// Deriva de forma determinista el secreto inicial de una cadena WOTS+ desde `master_seed`.
#[inline]
fn derive_wots_secret_element(
    master_seed: &XmssDigest,
    pub_seed: XmssPubSeed,
    leaf_index: u32,
    chain_idx: u16,
) -> XmssDigest {
    let mut state = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
    state[0..4].copy_from_slice(master_seed);
    state[4..6].copy_from_slice(&pub_seed);
    state[6] = GoldilocksField::new(leaf_index as u64);
    state[7] = GoldilocksField::new(chain_idx as u64);
    state[8..12].copy_from_slice(&POSEIDON2_DOMAIN_XMSS_PRF);
    crate::stark::poseidon2::poseidon2_permute_zeroized(&mut state);
    let out = [state[0], state[1], state[2], state[3]];
    // AUD6-B01: Zeroizar estado secreto Poseidon2 en stack antes de retornar
    for limb in &mut state {
        limb.0.zeroize();
    }
    out
}

/// Comprime los `WOTS_LEN` (67) elementos públicos de WOTS+ en una única hoja Merkle de 4 `GoldilocksField`
/// usando una esponja Poseidon2 (rate = 8 elementos, ~34 permutaciones).
pub fn compress_wots_pk_to_leaf(
    pk_chunks: &[XmssDigest; WOTS_LEN],
    pub_seed: XmssPubSeed,
    leaf_index: u32,
) -> XmssDigest {
    let mut state = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
    state[0..2].copy_from_slice(&pub_seed);
    state[2] = GoldilocksField::new(leaf_index as u64);
    state[3] = GoldilocksField::new(WOTS_LEN as u64);
    state[8..12].copy_from_slice(&POSEIDON2_DOMAIN_XMSS_LTREE);
    poseidon2_permute(&mut state);

    // Absorber de a 2 digests (8 GoldilocksField = rate completo) por permutación
    let mut idx = 0;
    while idx < WOTS_LEN {
        for j in 0..4 {
            state[j] = state[j] + pk_chunks[idx][j];
        }
        if idx + 1 < WOTS_LEN {
            for j in 0..4 {
                state[4 + j] = state[4 + j] + pk_chunks[idx + 1][j];
            }
        }
        poseidon2_permute(&mut state);
        idx += 2;
    }

    [state[0], state[1], state[2], state[3]]
}

/// Comprime dos nodos hijos del árbol Merkle XMSS en su padre mediante 1 permutación Poseidon2.
#[inline]
pub fn hash_xmss_merkle_node(left: &XmssDigest, right: &XmssDigest) -> XmssDigest {
    let mut state = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
    state[0..4].copy_from_slice(left);
    state[4..8].copy_from_slice(right);
    state[8..12].copy_from_slice(&POSEIDON2_DOMAIN_XMSS_MERKLE);
    poseidon2_permute(&mut state);
    let out = [state[0], state[1], state[2], state[3]];
    // AUD6-B01: Zeroizar estado secreto Poseidon2 en stack antes de retornar
    for limb in &mut state {
        limb.0.zeroize();
    }
    out
}

/// Prepara el estado base Poseidon2 ligado a `(pk_root, pub_seed, leaf_index, message)`
/// antes de absorber `msg_nonce` en el bucle de *grinding* Target-Sum.
#[inline]
fn wots_message_base_state(
    pk_root: &XmssDigest,
    pub_seed: XmssPubSeed,
    leaf_index: u32,
    message: &[u8],
) -> [GoldilocksField; POSEIDON2_WIDTH] {
    let msg_b3 = blake3::hash(message);
    let b = msg_b3.as_bytes();
    let m0 = GoldilocksField::new(u64::from_le_bytes(b[0..8].try_into().unwrap()));
    let m1 = GoldilocksField::new(u64::from_le_bytes(b[8..16].try_into().unwrap()));
    let m2 = GoldilocksField::new(u64::from_le_bytes(b[16..24].try_into().unwrap()));
    let m3 = GoldilocksField::new(u64::from_le_bytes(b[24..32].try_into().unwrap()));

    let mut state = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
    state[0..4].copy_from_slice(pk_root);
    state[4..6].copy_from_slice(&pub_seed);
    state[6] = GoldilocksField::new(leaf_index as u64);
    state[7] = GoldilocksField::new(message.len() as u64);
    state[8..12].copy_from_slice(&POSEIDON2_DOMAIN_XMSS_MSG);
    poseidon2_permute(&mut state);

    state[0] = state[0] + m0;
    state[1] = state[1] + m1;
    state[2] = state[2] + m2;
    state[3] = state[3] + m3;
    state
}

/// Extrae 64 dígitos de 3 bits (`0..=7`) y su suma a partir de 3 `GoldilocksField` (192 bits).
#[inline]
fn extract_digits_and_sum(words: &[GoldilocksField; 3]) -> ([u8; WOTS_LEN], u32) {
    let mut raw = [0u8; 24];
    raw[0..8].copy_from_slice(&words[0].to_le_bytes());
    raw[8..16].copy_from_slice(&words[1].to_le_bytes());
    raw[16..24].copy_from_slice(&words[2].to_le_bytes());

    let mut digits = [0u8; WOTS_LEN];
    let mut sum: u32 = 0;
    // 8 grupos de 3 bytes (24 bits) -> 8 dígitos de 3 bits cada uno = 64 dígitos.
    for g in 0..8 {
        let base = g * 3;
        let bits = (raw[base] as u32)
            | ((raw[base + 1] as u32) << 8)
            | ((raw[base + 2] as u32) << 16);
        for k in 0..8 {
            let d = ((bits >> (3 * k)) & 0x07) as u8;
            digits[g * 8 + k] = d;
            sum += d as u32;
        }
    }
    (digits, sum)
}

/// Hashea un mensaje vinculado a `(pk_root, pub_seed, leaf_index, msg_nonce)` y extrae los
/// `WOTS_LEN` (64) dígitos en `0..=7` junto con su suma $\sum m_i$.
pub fn wots_message_digits(
    pk_root: &XmssDigest,
    pub_seed: XmssPubSeed,
    leaf_index: u32,
    msg_nonce: u32,
    message: &[u8],
) -> ([u8; WOTS_LEN], u32) {
    let mut state = wots_message_base_state(pk_root, pub_seed, leaf_index, message);
    state[4] = state[4] + GoldilocksField::new(msg_nonce as u64);
    poseidon2_permute(&mut state);
    extract_digits_and_sum(&[state[0], state[1], state[2]])
}

/// Calcula y valida que los dígitos del mensaje para `msg_nonce` cumplan exactamente
/// la invariante *Target-Sum* $\sum_{i=0}^{63} m_i = S_{\text{target}}$.
pub fn wots_verify_target_sum_digits(
    pk_root: &XmssDigest,
    pub_seed: XmssPubSeed,
    leaf_index: u32,
    msg_nonce: u32,
    message: &[u8],
) -> Result<[u8; WOTS_LEN], ZkError> {
    let (digits, sum) = wots_message_digits(pk_root, pub_seed, leaf_index, msg_nonce, message);
    if sum != WOTS_TARGET_SUM {
        return Err(ZkError::InvalidSignature(format!(
            "Target-Sum WOTS inválido: suma={sum}, esperada={WOTS_TARGET_SUM}"
        )));
    }
    Ok(digits)
}

/// Busca mediante *grinding* ligero un `msg_nonce: u32` tal que $\sum m_i = S_{\text{target}}$.
pub fn wots_grind_target_sum_digits(
    pk_root: &XmssDigest,
    pub_seed: XmssPubSeed,
    leaf_index: u32,
    message: &[u8],
) -> Result<(u32, [u8; WOTS_LEN]), ZkError> {
    let base_state = wots_message_base_state(pk_root, pub_seed, leaf_index, message);
    for nonce in 0..=u32::MAX {
        let mut state = base_state;
        state[4] = state[4] + GoldilocksField::new(nonce as u64);
        poseidon2_permute(&mut state);
        let (digits, sum) = extract_digits_and_sum(&[state[0], state[1], state[2]]);
        if sum == WOTS_TARGET_SUM {
            return Ok((nonce, digits));
        }
    }
    Err(ZkError::InvalidSignature(
        "No se encontró msg_nonce válido para Target-Sum WOTS".into(),
    ))
}

/// Clave pública compacta `Poseidon2-XMSS` (49 bytes serializados).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmssPublicKey {
    /// Raíz Merkle Poseidon2 de 256 bits (4 elementos Goldilocks).
    pub root: XmssDigest,
    /// Semilla pública de 128 bits (2 elementos Goldilocks).
    pub pub_seed: XmssPubSeed,
    /// Altura del árbol Merkle ($2^{\text{height}}$ firmas disponibles).
    pub height: u8,
}

impl XmssPublicKey {
    pub const SERIALIZED_LEN: usize = 32 + 16 + 1;

    /// Capacidad máxima de firmas de esta clave pública ($2^{\text{height}}$).
    /// AUD-M03: Protegido contra shift overflow si `height` está fuera de rango.
    #[inline]
    pub fn max_signatures(&self) -> u32 {
        if !(XMSS_MIN_HEIGHT..=XMSS_MAX_HEIGHT).contains(&self.height) {
            return 0;
        }
        1u32 << self.height
    }

    /// Raíz Merkle en 32 bytes (identificador canónico compacto).
    #[inline]
    pub fn root_bytes(&self) -> [u8; 32] {
        digest_to_bytes(&self.root)
    }

    /// Serialización canónica de 49 bytes: `root(32) || pub_seed(16) || height(1)`.
    pub fn to_bytes(&self) -> [u8; Self::SERIALIZED_LEN] {
        let mut out = [0u8; Self::SERIALIZED_LEN];
        out[0..32].copy_from_slice(&digest_to_bytes(&self.root));
        out[32..40].copy_from_slice(&self.pub_seed[0].to_le_bytes());
        out[40..48].copy_from_slice(&self.pub_seed[1].to_le_bytes());
        out[48] = self.height;
        out
    }

    /// Deserialización canónica validando rango de altura y canonicidad Goldilocks.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() != Self::SERIALIZED_LEN {
            return Err(ZkError::Serialization(
                "Longitud inválida para XmssPublicKey (esperados 49 bytes)".into(),
            ));
        }
        let height = bytes[48];
        if !(XMSS_MIN_HEIGHT..=XMSS_MAX_HEIGHT).contains(&height) {
            return Err(ZkError::Serialization(format!(
                "Altura de árbol XMSS fuera de rango: {height}"
            )));
        }
        let root = digest_from_bytes(bytes[0..32].try_into().unwrap())?;
        let s0 = GoldilocksField::try_from_le_bytes(bytes[32..40].try_into().unwrap())?;
        let s1 = GoldilocksField::try_from_le_bytes(bytes[40..48].try_into().unwrap())?;
        Ok(Self {
            root,
            pub_seed: [s0, s1],
            height,
        })
    }

    /// Verifica una firma `Poseidon2-XMSS` sobre `message`.
    pub fn verify(&self, message: &[u8], sig: &XmssSignature) -> Result<(), ZkError> {
        if !(XMSS_MIN_HEIGHT..=XMSS_MAX_HEIGHT).contains(&self.height) {
            return Err(ZkError::InvalidSignature(format!(
                "Altura de árbol XMSS fuera de rango: {}",
                self.height
            )));
        }
        if sig.auth_path.len() != self.height as usize {
            return Err(ZkError::InvalidSignature(
                "Longitud de ruta Merkle XMSS no coincide con la altura de la clave pública".into(),
            ));
        }
        if sig.leaf_index >= self.max_signatures() {
            return Err(ZkError::InvalidSignature(
                "Índice de hoja XMSS fuera de rango".into(),
            ));
        }

        let digits = wots_verify_target_sum_digits(
            &self.root,
            self.pub_seed,
            sig.leaf_index,
            sig.msg_nonce,
            message,
        )?;

        // 1. Completar cada una de las 64 cadenas WOTS+ desde `digits[i]` hasta `WOTS_MAX_STEP` (7)
        let mut pk_chunks = [[GoldilocksField::ZERO; 4]; WOTS_LEN];
        for i in 0..WOTS_LEN {
            let d = digits[i];
            let remaining = (WOTS_MAX_STEP as u8) - d;
            pk_chunks[i] = wots_chain(
                sig.wots_sig[i],
                self.pub_seed,
                sig.leaf_index,
                i as u16,
                d,
                remaining,
            );
        }

        // 2. Comprimir los 64 chunks públicos WOTS+ a la hoja Merkle
        let mut cur = compress_wots_pk_to_leaf(&pk_chunks, self.pub_seed, sig.leaf_index);

        // 3. Subir la ruta de autenticación Merkle hasta la raíz
        let mut idx = sig.leaf_index;
        for sib in &sig.auth_path {
            cur = if idx & 1 == 0 {
                hash_xmss_merkle_node(&cur, sib)
            } else {
                hash_xmss_merkle_node(sib, &cur)
            };
            idx >>= 1;
        }

        if cur != self.root {
            return Err(ZkError::InvalidSignature(
                "Raíz Merkle reconstruida no coincide con XmssPublicKey".into(),
            ));
        }

        Ok(())
    }
}

/// Firma `Poseidon2-WOTS+ Target-Sum / XMSS` completa (para mempool y entrada al prover `BatchSigAir`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmssSignature {
    /// Índice de la hoja WOTS+ consumida (`0 .. 2^height - 1`).
    pub leaf_index: u32,
    /// Nonce de *grinding* que garantiza $\sum_{i=0}^{63} m_i = S_{\text{target}}$.
    pub msg_nonce: u32,
    /// Los 64 nodos intermedios de las cadenas WOTS+.
    pub wots_sig: [XmssDigest; WOTS_LEN],
    /// Ruta de autenticación Merkle (`height` nodos hermanos de 32 bytes).
    pub auth_path: Vec<XmssDigest>,
}

impl XmssSignature {
    /// Serialización canónica: `leaf_index(4) || msg_nonce(4) || wots_sig(64*32) || path_len(1) || auth_path(h*32)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + WOTS_LEN * 32 + 1 + self.auth_path.len() * 32);
        out.extend_from_slice(&self.leaf_index.to_le_bytes());
        out.extend_from_slice(&self.msg_nonce.to_le_bytes());
        for elem in &self.wots_sig {
            out.extend_from_slice(&digest_to_bytes(elem));
        }
        out.push(self.auth_path.len() as u8);
        for sib in &self.auth_path {
            out.extend_from_slice(&digest_to_bytes(sib));
        }
        out
    }

    /// Deserialización canónica con validación estricta de longitud y elementos Goldilocks.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        let min_len = 8 + WOTS_LEN * 32 + 1;
        if bytes.len() < min_len {
            return Err(ZkError::Serialization("XmssSignature truncada".into()));
        }
        let leaf_index = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let msg_nonce = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let mut off = 8usize;
        let mut wots_sig = [[GoldilocksField::ZERO; 4]; WOTS_LEN];
        for slot in &mut wots_sig {
            let chunk: &[u8; 32] = bytes[off..off + 32].try_into().unwrap();
            *slot = digest_from_bytes(chunk)?;
            off += 32;
        }
        let path_len = bytes[off] as usize;
        off += 1;
        if !(XMSS_MIN_HEIGHT as usize..=XMSS_MAX_HEIGHT as usize).contains(&path_len) {
            return Err(ZkError::Serialization(format!(
                "Altura de ruta Merkle XMSS inválida: {path_len}"
            )));
        }
        if bytes.len() != off + path_len * 32 {
            return Err(ZkError::Serialization(
                "Longitud exacta de XmssSignature no coincide con auth_path".into(),
            ));
        }
        let mut auth_path = Vec::with_capacity(path_len);
        for _ in 0..path_len {
            let chunk: &[u8; 32] = bytes[off..off + 32].try_into().unwrap();
            auth_path.push(digest_from_bytes(chunk)?);
            off += 32;
        }
        Ok(Self {
            leaf_index,
            msg_nonce,
            wots_sig,
            auth_path,
        })
    }
}

/// Estado secreto persistible (53 bytes) para guardar cifrado en `rots-wallet`.
///
/// Contiene la semilla maestra, semilla pública, altura del árbol y el contador monótono
/// `next_index` que garantiza que ninguna hoja WOTS+ se reutilice jamás.
#[derive(Clone, PartialEq, Eq)]
pub struct XmssSecretState {
    pub master_seed: [u8; 32],
    pub pub_seed: [u8; 16],
    pub height: u8,
    pub next_index: u32,
}

impl core::fmt::Debug for XmssSecretState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("XmssSecretState")
            .field("master_seed", &"[REDACTED]")
            .field("height", &self.height)
            .field("next_index", &self.next_index)
            .finish()
    }
}

impl Drop for XmssSecretState {
    fn drop(&mut self) {
        self.master_seed.zeroize();
    }
}

impl XmssSecretState {
    pub const SERIALIZED_LEN: usize = 32 + 16 + 1 + 4;

    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; Self::SERIALIZED_LEN]> {
        let mut out = zeroize::Zeroizing::new([0u8; Self::SERIALIZED_LEN]);
        out[0..32].copy_from_slice(&self.master_seed);
        out[32..48].copy_from_slice(&self.pub_seed);
        out[48] = self.height;
        out[49..53].copy_from_slice(&self.next_index.to_le_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() != Self::SERIALIZED_LEN {
            return Err(ZkError::Serialization(
                "Longitud inválida para XmssSecretState (esperados 53 bytes)".into(),
            ));
        }
        let height = bytes[48];
        if !(XMSS_MIN_HEIGHT..=XMSS_MAX_HEIGHT).contains(&height) {
            return Err(ZkError::Serialization(format!(
                "Altura XMSS inválida en estado secreto: {height}"
            )));
        }
        let mut master_seed = [0u8; 32];
        master_seed.copy_from_slice(&bytes[0..32]);
        let mut pub_seed = [0u8; 16];
        pub_seed.copy_from_slice(&bytes[32..48]);
        let next_index = u32::from_le_bytes(bytes[49..53].try_into().unwrap());
        Ok(Self {
            master_seed,
            pub_seed,
            height,
            next_index,
        })
    }
}

/// Par de claves `Poseidon2-XMSS` en memoria con árbol Merkle precalculado para firma instantánea (~0,5 ms).
pub struct XmssKeyPair {
    master_seed: XmssDigest,
    public_key: XmssPublicKey,
    next_index: u32,
    /// Capas del árbol Merkle XMSS (`layers[0]` = hojas, `layers[height]` = `[root]`).
    tree_layers: Vec<Vec<XmssDigest>>,
}

impl Drop for XmssKeyPair {
    fn drop(&mut self) {
        for limb in &mut self.master_seed {
            limb.0.zeroize();
        }
    }
}

fn random_field_elem<R: RngCore + CryptoRng>(rng: &mut R) -> GoldilocksField {
    GoldilocksField::new(rng.next_u64())
}

/// AUD7-B01: Contenedor RAII para secretos WOTS+ (`XmssDigest`) que zeroiza automáticamente al salir de ámbito.
struct ZeroizingXmssDigest(XmssDigest);

impl Drop for ZeroizingXmssDigest {
    fn drop(&mut self) {
        for limb in &mut self.0 {
            limb.0.zeroize();
        }
    }
}

fn compute_leaf(master_seed: &XmssDigest, pub_seed: XmssPubSeed, leaf_index: u32) -> XmssDigest {
    let mut pk_chunks = [[GoldilocksField::ZERO; 4]; WOTS_LEN];
    for c in 0..WOTS_LEN {
        let sk = ZeroizingXmssDigest(derive_wots_secret_element(master_seed, pub_seed, leaf_index, c as u16));
        pk_chunks[c] = wots_chain(sk.0, pub_seed, leaf_index, c as u16, 0, WOTS_MAX_STEP as u8);
    }
    compress_wots_pk_to_leaf(&pk_chunks, pub_seed, leaf_index)
}

fn build_xmss_tree(
    master_seed: &XmssDigest,
    pub_seed: XmssPubSeed,
    height: u8,
) -> Vec<Vec<XmssDigest>> {
    let num_leaves = 1usize << height;
    let threads = parallel_threads();

    #[cfg(not(target_arch = "wasm32"))]
    let leaves: Vec<XmssDigest> = if threads > 1 && num_leaves >= 16 {
        let chunk = num_leaves.div_ceil(threads);
        let mut out = vec![[GoldilocksField::ZERO; 4]; num_leaves];
        std::thread::scope(|s| {
            for (t_idx, dst_chunk) in out.chunks_mut(chunk).enumerate() {
                let start = t_idx * chunk;
                s.spawn(move || {
                    for (local_i, dst) in dst_chunk.iter_mut().enumerate() {
                        *dst = compute_leaf(master_seed, pub_seed, (start + local_i) as u32);
                    }
                });
            }
        });
        out
    } else {
        (0..num_leaves)
            .map(|i| compute_leaf(master_seed, pub_seed, i as u32))
            .collect()
    };

    #[cfg(target_arch = "wasm32")]
    let leaves: Vec<XmssDigest> = {
        let _ = threads;
        (0..num_leaves)
            .map(|i| compute_leaf(master_seed, pub_seed, i as u32))
            .collect()
    };

    let mut layers = Vec::with_capacity(height as usize + 1);
    layers.push(leaves);
    while layers.last().unwrap().len() > 1 {
        let prev = layers.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            next.push(hash_xmss_merkle_node(&pair[0], &pair[1]));
        }
        layers.push(next);
    }
    layers
}

impl XmssKeyPair {
    /// Genera un nuevo par de claves `Poseidon2-XMSS` con la altura de árbol indicada (`2..=16`).
    pub fn generate<R: RngCore + CryptoRng>(height: u8, rng: &mut R) -> Result<Self, ZkError> {
        if !(XMSS_MIN_HEIGHT..=XMSS_MAX_HEIGHT).contains(&height) {
            return Err(ZkError::InvalidSignature(format!(
                "Altura de árbol XMSS fuera de rango ({XMSS_MIN_HEIGHT}..={XMSS_MAX_HEIGHT}): {height}"
            )));
        }
        let master_seed = [
            random_field_elem(rng),
            random_field_elem(rng),
            random_field_elem(rng),
            random_field_elem(rng),
        ];
        let pub_seed = [random_field_elem(rng), random_field_elem(rng)];
        let tree_layers = build_xmss_tree(&master_seed, pub_seed, height);
        let root = tree_layers.last().unwrap()[0];

        Ok(Self {
            master_seed,
            public_key: XmssPublicKey {
                root,
                pub_seed,
                height,
            },
            next_index: 0,
            tree_layers,
        })
    }

    /// Reconstruye el par de claves y su árbol Merkle desde un `XmssSecretState` persistido en disco.
    pub fn from_secret_state(state: &XmssSecretState) -> Result<Self, ZkError> {
        if !(XMSS_MIN_HEIGHT..=XMSS_MAX_HEIGHT).contains(&state.height) {
            return Err(ZkError::Serialization(format!(
                "Altura XMSS inválida: {}",
                state.height
            )));
        }
        let master_seed = digest_from_bytes(&state.master_seed)?;
        let s0 = GoldilocksField::try_from_le_bytes(state.pub_seed[0..8].try_into().unwrap())?;
        let s1 = GoldilocksField::try_from_le_bytes(state.pub_seed[8..16].try_into().unwrap())?;
        let pub_seed = [s0, s1];
        let tree_layers = build_xmss_tree(&master_seed, pub_seed, state.height);
        let root = tree_layers.last().unwrap()[0];

        Ok(Self {
            master_seed,
            public_key: XmssPublicKey {
                root,
                pub_seed,
                height: state.height,
            },
            next_index: state.next_index,
            tree_layers,
        })
    }

    /// Exporta el estado secreto actual (incluyendo `next_index` actualizado) para persistirlo en disco.
    pub fn export_secret_state(&self) -> XmssSecretState {
        let mut pub_seed = [0u8; 16];
        pub_seed[0..8].copy_from_slice(&self.public_key.pub_seed[0].to_le_bytes());
        pub_seed[8..16].copy_from_slice(&self.public_key.pub_seed[1].to_le_bytes());
        XmssSecretState {
            master_seed: digest_to_bytes(&self.master_seed),
            pub_seed,
            height: self.public_key.height,
            next_index: self.next_index,
        }
    }

    #[inline]
    pub fn public_key(&self) -> &XmssPublicKey {
        &self.public_key
    }

    #[inline]
    pub fn next_index(&self) -> u32 {
        self.next_index
    }

    #[inline]
    pub fn remaining_signatures(&self) -> u32 {
        self.public_key
            .max_signatures()
            .saturating_sub(self.next_index)
    }

    /// Firma `message` consumiendo irrepetiblemente la siguiente hoja WOTS+ del árbol XMSS.
    ///
    /// **IMPORTANTE:** Tras llamar a `sign`, la billetera DEBE persistir el nuevo `export_secret_state()`
    /// (con `next_index` incrementado) antes de difundir la firma a la red.
    pub fn sign(&mut self, message: &[u8]) -> Result<XmssSignature, ZkError> {
        let max_sigs = self.public_key.max_signatures();
        if self.next_index >= max_sigs {
            return Err(ZkError::InvalidSignature(
                "Todas las hojas de un solo uso de esta clave XMSS fueron agotadas; rota a una nueva clave".into(),
            ));
        }

        let leaf_index = self.next_index;
        // Avanzar el contador ANTES de generar la firma para impedir reutilización ante cualquier fallo
        self.next_index = self.next_index.saturating_add(1);

        let (msg_nonce, digits) = wots_grind_target_sum_digits(
            &self.public_key.root,
            self.public_key.pub_seed,
            leaf_index,
            message,
        )?;

        let mut wots_sig = [[GoldilocksField::ZERO; 4]; WOTS_LEN];
        for i in 0..WOTS_LEN {
            let sk = ZeroizingXmssDigest(derive_wots_secret_element(
                &self.master_seed,
                self.public_key.pub_seed,
                leaf_index,
                i as u16,
            ));
            wots_sig[i] = wots_chain(
                sk.0,
                self.public_key.pub_seed,
                leaf_index,
                i as u16,
                0,
                digits[i],
            );
        }

        let height = self.public_key.height as usize;
        let mut auth_path = Vec::with_capacity(height);
        let mut idx = leaf_index as usize;
        for layer in &self.tree_layers[..height] {
            let sib = idx ^ 1;
            auth_path.push(layer[sib]);
            idx >>= 1;
        }

        Ok(XmssSignature {
            leaf_index,
            msg_nonce,
            wots_sig,
            auth_path,
        })
    }
}
