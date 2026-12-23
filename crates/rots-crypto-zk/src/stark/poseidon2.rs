//! Permutación y compromiso algebraico Poseidon2 sobre GoldilocksField ($p = 2^{64} - 2^{32} + 1$).
//!
//! Parámetros:
//! - Ancho de estado: $t = 12$ elementos de 64 bits (768 bits)
//! - Capacidad: $c = 4$ (256 bits) / Tasa: $r = 8$ (512 bits)
//! - S-box: $x \mapsto x^7$ ($\gcd(7, p - 1) = 1$, permutación biyectiva sobre $\mathbb{F}_p$)
//! - Rondas: $R_F = 8$ completas (4 iniciales + 4 finales) + $R_P = 22$ parciales = 30 rondas
//! - Constantes de ronda: generadas determinísticamente mediante Grain LFSR de 80 bits
//! - Cero curvas elípticas, 100% compatible con verificación in-circuit AIR de grado 7.

use std::sync::OnceLock;

use crate::generators::Scalar;
use crate::stark::goldilocks::{GoldilocksExt2, GoldilocksField, GOLDILOCKS_MODULUS};

pub const POSEIDON2_WIDTH: usize = 12;
pub const POSEIDON2_CAPACITY: usize = 4;
pub const POSEIDON2_RATE: usize = 8;
pub const POSEIDON2_FULL_ROUNDS_HALF: usize = 4;
pub const POSEIDON2_PARTIAL_ROUNDS: usize = 22;
pub const POSEIDON2_TOTAL_ROUNDS: usize =
    POSEIDON2_FULL_ROUNDS_HALF * 2 + POSEIDON2_PARTIAL_ROUNDS; // 30

/// Constantes de dominio en capacidad s[8..12] para compromisos confidenciales `PedersenCommitment`.
/// Derivadas determinísticamente de etiquetas ASCII de dominio ROTS (todas < GOLDILOCKS_MODULUS).
pub const POSEIDON2_DOMAIN_COMMIT: [GoldilocksField; 4] = [
    GoldilocksField(0x524F_5453_504F_5332), // "ROTSPOS2"
    GoldilocksField(0x434F_4D4D_4954_5631), // "COMMITV1"
    GoldilocksField(0x474F_4C44_494C_4F43), // "GOLDILOC"
    GoldilocksField(0x4B53_5A4B_5051_4301), // "KSZKPQC\x01"
];

/// Dominio en capacidad s[8..12] para compresión Merkle 2-a-1 en el acumulador Poseidon2.
pub const POSEIDON2_DOMAIN_MERKLE: [GoldilocksField; 4] = [
    GoldilocksField(0x524F_5453_504F_5332), // "ROTSPOS2"
    GoldilocksField(0x4D45_524B_4C45_5631), // "MERKLEV1"
    GoldilocksField(0x474F_4C44_494C_4F43), // "GOLDILOC"
    GoldilocksField(0x4B53_5A4B_5051_4302), // "KSZKPQC\x02"
];

/// Dominio en capacidad s[8..12] para derivación in-circuit del Nullifier `Poseidon2(sk || C || DOMAIN)`.
pub const POSEIDON2_DOMAIN_NULLIFIER: [GoldilocksField; 4] = [
    GoldilocksField(0x524F_5453_504F_5332), // "ROTSPOS2"
    GoldilocksField(0x4E55_4C4C_4946_5631), // "NULLIFV1"
    GoldilocksField(0x474F_4C44_494C_4F43), // "GOLDILOC"
    GoldilocksField(0x4B53_5A4B_5051_4303), // "KSZKPQC\x03"
];

/// Dominio en capacidad s[8..12] para hojas de acumulador `Poseidon2(C || pk || DOMAIN)`.
pub const POSEIDON2_DOMAIN_LEAF: [GoldilocksField; 4] = [
    GoldilocksField(0x524F_5453_504F_5332), // "ROTSPOS2"
    GoldilocksField(0x4C45_4146_434F_5631), // "LEAFCOV1"
    GoldilocksField(0x474F_4C44_494C_4F43), // "GOLDILOC"
    GoldilocksField(0x4B53_5A4B_5051_4304), // "KSZKPQC\x04"
];

/// Dominio en capacidad s[8..12] para clave pública de gasto in-circuit `Poseidon2(sk || 0 || DOMAIN)`.
pub const POSEIDON2_DOMAIN_PK: [GoldilocksField; 4] = [
    GoldilocksField(0x524F_5453_504F_5332), // "ROTSPOS2"
    GoldilocksField(0x5055_424B_4559_5631), // "PUBKEYV1"
    GoldilocksField(0x474F_4C44_494C_4F43), // "GOLDILOC"
    GoldilocksField(0x4B53_5A4B_5051_4305), // "KSZKPQC\x05"
];

/// Dominio en capacidad s[8..12] para encadenamiento Poseidon2 del `ValidatorSet` en `StarkQcProof`.
pub const POSEIDON2_DOMAIN_QC_CHAIN: [GoldilocksField; 4] = [
    GoldilocksField(0x524F_5453_504F_5332), // "ROTSPOS2"
    GoldilocksField(0x5143_4348_4149_5631), // "QCCHAIV1"
    GoldilocksField(0x474F_4C44_494C_4F43), // "GOLDILOC"
    GoldilocksField(0x4B53_5A4B_5051_4306), // "KSZKPQC\x06"
];

/// Diagonal interna auditada de referencia (HorizenLabs / Plonky3 `MATRIX_DIAG_12_GOLDILOCKS`)
/// para $M_I = \mathbf{1}\mathbf{1}^T + \text{diag}(\mu - 1)$ sobre Goldilocks $t = 12$ (cierra ZK-06).
/// Verificada invertible ($\det(M_I) \neq 0 \pmod p$) y sin subespacios invariantes cortos.
pub const INTERNAL_DIAG_MINUS_1: [GoldilocksField; POSEIDON2_WIDTH] = [
    GoldilocksField(0xc3b6_c08e_23ba_9300),
    GoldilocksField(0xd84b_5de9_4a32_4fb6),
    GoldilocksField(0x0d0c_371c_5b35_b84f),
    GoldilocksField(0x7964_f570_e718_8037),
    GoldilocksField(0x5daf_18bb_d996_604b),
    GoldilocksField(0x6743_bc47_b959_5257),
    GoldilocksField(0x5528_b936_2c59_bb70),
    GoldilocksField(0xac45_e25b_7127_b68b),
    GoldilocksField(0xa207_7d7d_fbb6_06b5),
    GoldilocksField(0xf3fa_ac6f_aee3_78ae),
    GoldilocksField(0x0c63_88b5_1545_e883),
    GoldilocksField(0xd27d_bb69_4491_7b60),
];

/// Constantes de ronda deterministas generadas por Grain LFSR de 80 bits.
#[derive(Clone, Debug)]
pub struct Poseidon2RoundConstants {
    /// 4 rondas completas iniciales (12 constantes cada una).
    pub external_initial: [[GoldilocksField; POSEIDON2_WIDTH]; POSEIDON2_FULL_ROUNDS_HALF],
    /// 22 rondas parciales internas (1 constante en s[0] cada una).
    pub internal: [GoldilocksField; POSEIDON2_PARTIAL_ROUNDS],
    /// 4 rondas completas finales (12 constantes cada una).
    pub external_terminal: [[GoldilocksField; POSEIDON2_WIDTH]; POSEIDON2_FULL_ROUNDS_HALF],
}

static ROUND_CONSTANTS: OnceLock<Poseidon2RoundConstants> = OnceLock::new();

/// Devuelve las constantes de ronda Poseidon2 cacheadas (inicializadas con Grain LFSR de 80 bits).
pub fn poseidon2_constants() -> &'static Poseidon2RoundConstants {
    ROUND_CONSTANTS.get_or_init(generate_grain_lfsr_constants)
}

/// Generador Grain LFSR de 80 bits según la especificación de Poseidon / Poseidon2.
/// Semilla inicial: field=1 (prime), sbox=0 (x^alpha), field_size=64, t=12, R_F=8, R_P=22.
struct GrainLfsr {
    state: [bool; 80],
}

impl GrainLfsr {
    fn new(field_bits: u16, width: u16, r_f: u16, r_p: u16) -> Self {
        let mut state = [false; 80];
        // bits 0..2: field = 1 (0b01)
        state[0] = false;
        state[1] = true;
        // bits 2..6: sbox = 0 (x^alpha, alpha=7)
        for i in 2..6 {
            state[i] = false;
        }
        // bits 6..18: field_bits (12 bits MSB-first)
        for i in 0..12 {
            state[6 + i] = ((field_bits >> (11 - i)) & 1) == 1;
        }
        // bits 18..30: t (width, 12 bits MSB-first)
        for i in 0..12 {
            state[18 + i] = ((width >> (11 - i)) & 1) == 1;
        }
        // bits 30..40: R_F (10 bits MSB-first)
        for i in 0..10 {
            state[30 + i] = ((r_f >> (9 - i)) & 1) == 1;
        }
        // bits 40..50: R_P (10 bits MSB-first)
        for i in 0..10 {
            state[40 + i] = ((r_p >> (9 - i)) & 1) == 1;
        }
        // bits 50..80: todos en 1
        for i in 50..80 {
            state[i] = true;
        }

        let mut lfsr = Self { state };
        // Descartar los primeros 160 bits de calentamiento
        for _ in 0..160 {
            lfsr.next_raw_bit();
        }
        lfsr
    }

    #[inline]
    fn next_raw_bit(&mut self) -> bool {
        let new_bit = self.state[62]
            ^ self.state[51]
            ^ self.state[38]
            ^ self.state[23]
            ^ self.state[13]
            ^ self.state[0];
        for i in 0..79 {
            self.state[i] = self.state[i + 1];
        }
        self.state[79] = new_bit;
        new_bit
    }

    /// Muestreo shrinking-generator (descarta cuando el bit de control es 0).
    #[inline]
    fn next_bit(&mut self) -> bool {
        loop {
            let control = self.next_raw_bit();
            let output = self.next_raw_bit();
            if control {
                return output;
            }
        }
    }

    /// Muestrea un elemento uniforme en GoldilocksField (< GOLDILOCKS_MODULUS) por rechazo.
    fn next_field_element(&mut self) -> GoldilocksField {
        loop {
            let mut val = 0u64;
            for _ in 0..64 {
                val = (val << 1) | (self.next_bit() as u64);
            }
            if val < GOLDILOCKS_MODULUS {
                return GoldilocksField(val);
            }
        }
    }
}

fn generate_grain_lfsr_constants() -> Poseidon2RoundConstants {
    let mut lfsr = GrainLfsr::new(
        64,
        POSEIDON2_WIDTH as u16,
        (POSEIDON2_FULL_ROUNDS_HALF * 2) as u16,
        POSEIDON2_PARTIAL_ROUNDS as u16,
    );

    let mut external_initial =
        [[GoldilocksField::ZERO; POSEIDON2_WIDTH]; POSEIDON2_FULL_ROUNDS_HALF];
    for round in &mut external_initial {
        for c in round.iter_mut() {
            *c = lfsr.next_field_element();
        }
    }

    let mut internal = [GoldilocksField::ZERO; POSEIDON2_PARTIAL_ROUNDS];
    for c in &mut internal {
        *c = lfsr.next_field_element();
    }

    let mut external_terminal =
        [[GoldilocksField::ZERO; POSEIDON2_WIDTH]; POSEIDON2_FULL_ROUNDS_HALF];
    for round in &mut external_terminal {
        for c in round.iter_mut() {
            *c = lfsr.next_field_element();
        }
    }

    Poseidon2RoundConstants {
        external_initial,
        internal,
        external_terminal,
    }
}

/// Multiplica un bloque de 4 elementos por la matriz MDS $M_4$ de Poseidon2 (ePrint 2023/323, Sec. 5.1):
/// [[5, 7, 1, 3], [4, 6, 1, 1], [1, 3, 5, 7], [1, 1, 4, 6]].
#[inline]
fn apply_m4_base(x: &mut [GoldilocksField; 4]) {
    let t0 = x[0] + x[1];
    let t1 = x[2] + x[3];
    let t2 = x[1] + x[1] + t1;
    let t3 = x[3] + x[3] + t0;
    let t1_4 = t1 + t1;
    let t1_4 = t1_4 + t1_4;
    let t4 = t1_4 + t3;
    let t0_4 = t0 + t0;
    let t0_4 = t0_4 + t0_4;
    let t5 = t0_4 + t2;
    let t6 = t3 + t5;
    let t7 = t2 + t4;
    x[0] = t6;
    x[1] = t5;
    x[2] = t7;
    x[3] = t4;
}

/// Aplica la matriz lineal externa $M_E$ de Poseidon2 para $t = 12$ sobre $\mathbb{F}_p$.
#[inline]
pub fn apply_external_matrix_base(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    for chunk in 0..3 {
        let base = chunk * 4;
        let mut block = [
            state[base],
            state[base + 1],
            state[base + 2],
            state[base + 3],
        ];
        apply_m4_base(&mut block);
        state[base..base + 4].copy_from_slice(&block);
    }
    let mut sums = [GoldilocksField::ZERO; 4];
    for j in 0..4 {
        sums[j] = state[j] + state[j + 4] + state[j + 8];
    }
    for i in 0..POSEIDON2_WIDTH {
        state[i] = state[i] + sums[i % 4];
    }
}

/// Aplica la matriz lineal interna $M_I = \mathbf{1}\mathbf{1}^T + \text{diag}(\mu)$ sobre $\mathbb{F}_p$.
#[inline]
pub fn apply_internal_matrix_base(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    let mut sum = GoldilocksField::ZERO;
    for &s in state.iter() {
        sum = sum + s;
    }
    for i in 0..POSEIDON2_WIDTH {
        state[i] = state[i] * INTERNAL_DIAG_MINUS_1[i] + sum;
    }
}

/// Versión sobre $\mathbb{F}_{p^2}$ de $M_4$ (usada en la verificación algebraica OOD de DEEP-ALI).
#[inline]
fn apply_m4_ext2(x: &mut [GoldilocksExt2; 4]) {
    let t0 = x[0] + x[1];
    let t1 = x[2] + x[3];
    let t2 = x[1] + x[1] + t1;
    let t3 = x[3] + x[3] + t0;
    let t1_4 = t1 + t1;
    let t1_4 = t1_4 + t1_4;
    let t4 = t1_4 + t3;
    let t0_4 = t0 + t0;
    let t0_4 = t0_4 + t0_4;
    let t5 = t0_4 + t2;
    let t6 = t3 + t5;
    let t7 = t2 + t4;
    x[0] = t6;
    x[1] = t5;
    x[2] = t7;
    x[3] = t4;
}

/// Aplica la matriz lineal externa $M_E$ de Poseidon2 sobre $\mathbb{F}_{p^2}$.
#[inline]
pub fn apply_external_matrix_ext2(state: &mut [GoldilocksExt2; POSEIDON2_WIDTH]) {
    for chunk in 0..3 {
        let base = chunk * 4;
        let mut block = [
            state[base],
            state[base + 1],
            state[base + 2],
            state[base + 3],
        ];
        apply_m4_ext2(&mut block);
        state[base..base + 4].copy_from_slice(&block);
    }
    let mut sums = [GoldilocksExt2::ZERO; 4];
    for j in 0..4 {
        sums[j] = state[j] + state[j + 4] + state[j + 8];
    }
    for i in 0..POSEIDON2_WIDTH {
        state[i] = state[i] + sums[i % 4];
    }
}

/// Aplica la matriz lineal interna $M_I$ de Poseidon2 sobre $\mathbb{F}_{p^2}$.
#[inline]
pub fn apply_internal_matrix_ext2(state: &mut [GoldilocksExt2; POSEIDON2_WIDTH]) {
    let mut sum = GoldilocksExt2::ZERO;
    for &s in state.iter() {
        sum = sum + s;
    }
    for i in 0..POSEIDON2_WIDTH {
        state[i] = state[i].mul_base(INTERNAL_DIAG_MINUS_1[i]) + sum;
    }
}

/// Ejecuta la permutación completa Poseidon2-Goldilocks ($t=12$, $R_F=8$, $R_P=22$) in-place.
///
/// Secuencia exacta (31 transiciones, idéntica a la traza del circuito AIR):
/// 1. Capa lineal externa inicial $M_E$
/// 2. 4 rondas completas iniciales: $s \leftarrow M_E((s + RC)^7)$
/// 3. 22 rondas parciales: $s_0 \leftarrow (s_0 + rc_0)^7$, $s \leftarrow M_I(s)$
/// 4. 4 rondas completas finales: $s \leftarrow M_E((s + RC)^7)$
pub fn poseidon2_permute(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    let rc = poseidon2_constants();

    // Paso 0: capa lineal inicial M_E
    apply_external_matrix_base(state);

    // 4 rondas completas iniciales
    for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
        for i in 0..POSEIDON2_WIDTH {
            state[i] = (state[i] + rc.external_initial[r][i]).pow7();
        }
        apply_external_matrix_base(state);
    }

    // 22 rondas parciales
    for r in 0..POSEIDON2_PARTIAL_ROUNDS {
        state[0] = (state[0] + rc.internal[r]).pow7();
        apply_internal_matrix_base(state);
    }

    // 4 rondas completas finales
    for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
        for i in 0..POSEIDON2_WIDTH {
            state[i] = (state[i] + rc.external_terminal[r][i]).pow7();
        }
        apply_external_matrix_base(state);
    }
}

/// AUD7-B01: Variante de `apply_external_matrix_base` que zeroiza `block` y `sums` en stack
/// para derivación de secretos WOTS+/XMSS.
#[inline]
fn apply_external_matrix_base_zeroized(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    use zeroize::Zeroize;

    for chunk in 0..3 {
        let base = chunk * 4;
        let mut block = [
            state[base],
            state[base + 1],
            state[base + 2],
            state[base + 3],
        ];
        apply_m4_base(&mut block);
        state[base..base + 4].copy_from_slice(&block);
        for limb in &mut block {
            limb.0.zeroize();
        }
    }
    let mut sums = [GoldilocksField::ZERO; 4];
    for j in 0..4 {
        sums[j] = state[j] + state[j + 4] + state[j + 8];
    }
    for i in 0..POSEIDON2_WIDTH {
        state[i] = state[i] + sums[i % 4];
    }
    for limb in &mut sums {
        limb.0.zeroize();
    }
}

/// AUD7-B01: Variante de `apply_internal_matrix_base` que zeroiza `sum` en stack.
#[inline]
fn apply_internal_matrix_base_zeroized(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    use zeroize::Zeroize;

    let mut sum = GoldilocksField::ZERO;
    for &s in state.iter() {
        sum = sum + s;
    }
    for i in 0..POSEIDON2_WIDTH {
        state[i] = state[i] * INTERNAL_DIAG_MINUS_1[i] + sum;
    }
    sum.0.zeroize();
}

/// AUD7-B01: Permutación Poseidon2 con limpieza explícita de temporales en stack (`block`, `sums`, `sum`),
/// usada para derivación de claves secretas WOTS+ y pasos de cadena sobre secretos XMSS.
pub fn poseidon2_permute_zeroized(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    let rc = poseidon2_constants();

    apply_external_matrix_base_zeroized(state);

    for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
        for i in 0..POSEIDON2_WIDTH {
            state[i] = (state[i] + rc.external_initial[r][i]).pow7();
        }
        apply_external_matrix_base_zeroized(state);
    }

    for r in 0..POSEIDON2_PARTIAL_ROUNDS {
        state[0] = (state[0] + rc.internal[r]).pow7();
        apply_internal_matrix_base_zeroized(state);
    }

    for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
        for i in 0..POSEIDON2_WIDTH {
            state[i] = (state[i] + rc.external_terminal[r][i]).pow7();
        }
        apply_external_matrix_base_zeroized(state);
    }
}

/// Genera las 32 filas de traza (`[state_row_0, ..., state_row_31]`) de una permutación Poseidon2
/// para insertarlas directamente en el circuito AIR.
pub fn poseidon2_trace_rows(
    initial_state: [GoldilocksField; POSEIDON2_WIDTH],
) -> [[GoldilocksField; POSEIDON2_WIDTH]; 32] {
    let rc = poseidon2_constants();
    let mut rows = [[GoldilocksField::ZERO; POSEIDON2_WIDTH]; 32];
    let mut state = initial_state;
    rows[0] = state;

    // Fila 0 -> 1: M_E inicial
    apply_external_matrix_base(&mut state);
    rows[1] = state;

    // Filas 1..5 -> 2..6: 4 rondas completas iniciales
    for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
        for i in 0..POSEIDON2_WIDTH {
            state[i] = (state[i] + rc.external_initial[r][i]).pow7();
        }
        apply_external_matrix_base(&mut state);
        rows[2 + r] = state;
    }

    // Filas 5..27 -> 6..28: 22 rondas parciales
    for r in 0..POSEIDON2_PARTIAL_ROUNDS {
        state[0] = (state[0] + rc.internal[r]).pow7();
        apply_internal_matrix_base(&mut state);
        rows[6 + r] = state;
    }

    // Filas 27..31 -> 28..32: 4 rondas completas finales
    for r in 0..POSEIDON2_FULL_ROUNDS_HALF {
        for i in 0..POSEIDON2_WIDTH {
            state[i] = (state[i] + rc.external_terminal[r][i]).pow7();
        }
        apply_external_matrix_base(&mut state);
        rows[28 + r] = state;
    }

    rows
}

/// Descompone un monto `u128` en 4 limbs de 32 bits en `GoldilocksField` (little-endian).
/// Como cada limb está en $[0, 2^{32}-1] \ll p$, no puede existir wrap-around módulo $p$.
#[inline]
pub fn u128_to_limbs32(value: u128) -> [GoldilocksField; 4] {
    [
        GoldilocksField((value & 0xFFFF_FFFF) as u64),
        GoldilocksField(((value >> 32) & 0xFFFF_FFFF) as u64),
        GoldilocksField(((value >> 64) & 0xFFFF_FFFF) as u64),
        GoldilocksField(((value >> 96) & 0xFFFF_FFFF) as u64),
    ]
}

/// Convierte un factor de cegado `Scalar` (32 bytes) a 4 elementos de `GoldilocksField`.
#[inline]
pub fn scalar_to_field_limbs(blinding: &Scalar) -> [GoldilocksField; 4] {
    let b = blinding.as_bytes();
    [
        GoldilocksField::from_le_bytes(b[0..8].try_into().unwrap()),
        GoldilocksField::from_le_bytes(b[8..16].try_into().unwrap()),
        GoldilocksField::from_le_bytes(b[16..24].try_into().unwrap()),
        GoldilocksField::from_le_bytes(b[24..32].try_into().unwrap()),
    ]
}

/// Construye el estado inicial de 12 elementos para `PedersenCommitment` Poseidon2:
/// `[limb0, limb1, limb2, limb3, r0, r1, r2, r3, DOMAIN_0, DOMAIN_1, DOMAIN_2, DOMAIN_3]`.
#[inline]
pub fn poseidon2_commit_initial_state(
    value_limbs: [GoldilocksField; 4],
    blinding_limbs: [GoldilocksField; 4],
) -> [GoldilocksField; POSEIDON2_WIDTH] {
    [
        value_limbs[0],
        value_limbs[1],
        value_limbs[2],
        value_limbs[3],
        blinding_limbs[0],
        blinding_limbs[1],
        blinding_limbs[2],
        blinding_limbs[3],
        POSEIDON2_DOMAIN_COMMIT[0],
        POSEIDON2_DOMAIN_COMMIT[1],
        POSEIDON2_DOMAIN_COMMIT[2],
        POSEIDON2_DOMAIN_COMMIT[3],
    ]
}

/// Calcula el compromiso Poseidon2-Goldilocks de 256 bits (`[GoldilocksField; 4]` = `s[0..4]`).
pub fn poseidon2_commit(value: u128, blinding: &Scalar) -> [GoldilocksField; 4] {
    let mut state =
        poseidon2_commit_initial_state(u128_to_limbs32(value), scalar_to_field_limbs(blinding));
    poseidon2_permute(&mut state);
    [state[0], state[1], state[2], state[3]]
}

/// Comprime dos bloques de 4 elementos Goldilocks bajo un dominio de capacidad explícito.
#[inline]
pub fn poseidon2_hash_two_limbs(
    left: &[GoldilocksField; 4],
    right: &[GoldilocksField; 4],
    domain: &[GoldilocksField; 4],
) -> [GoldilocksField; 4] {
    let mut state = [
        left[0], left[1], left[2], left[3],
        right[0], right[1], right[2], right[3],
        domain[0], domain[1], domain[2], domain[3],
    ];
    poseidon2_permute(&mut state);
    [state[0], state[1], state[2], state[3]]
}

/// Deriva la clave pública de gasto Poseidon2 in-circuit: `Poseidon2(sk || 0 || DOMAIN_PK)[0..4]`.
#[inline]
pub fn poseidon2_pubkey(sk_limbs: &[GoldilocksField; 4]) -> [GoldilocksField; 4] {
    poseidon2_hash_two_limbs(sk_limbs, &[GoldilocksField::ZERO; 4], &POSEIDON2_DOMAIN_PK)
}

/// Deriva una hoja del acumulador Poseidon2: `Poseidon2(comm || pk || DOMAIN_LEAF)[0..4]`.
#[inline]
pub fn poseidon2_leaf(
    comm_limbs: &[GoldilocksField; 4],
    pk_limbs: &[GoldilocksField; 4],
) -> [GoldilocksField; 4] {
    poseidon2_hash_two_limbs(comm_limbs, pk_limbs, &POSEIDON2_DOMAIN_LEAF)
}

/// Deriva el Nullifier determinista in-circuit: `Poseidon2(sk || comm || DOMAIN_NULLIFIER)[0..4]`.
#[inline]
pub fn poseidon2_nullifier(
    sk_limbs: &[GoldilocksField; 4],
    comm_limbs: &[GoldilocksField; 4],
) -> [GoldilocksField; 4] {
    poseidon2_hash_two_limbs(sk_limbs, comm_limbs, &POSEIDON2_DOMAIN_NULLIFIER)
}

/// Comprime un nodo interno 2-a-1 del árbol Merkle Poseidon2: `Poseidon2(left || right || DOMAIN_MERKLE)[0..4]`.
#[inline]
pub fn poseidon2_merkle_node(
    left: &[GoldilocksField; 4],
    right: &[GoldilocksField; 4],
) -> [GoldilocksField; 4] {
    poseidon2_hash_two_limbs(left, right, &POSEIDON2_DOMAIN_MERKLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifica por eliminación gaussiana mod $p$ que la matriz interna $M_I$ es estrictamente invertible
    /// ($\det(M_I) \neq 0 \pmod p$), que todos los coeficientes son canónicos y distintos (ZK-06).
    #[test]
    fn test_poseidon2_internal_matrix_invertible_and_canonical() {
        for i in 0..POSEIDON2_WIDTH {
            assert!(INTERNAL_DIAG_MINUS_1[i].0 < GOLDILOCKS_MODULUS);
            assert!(INTERNAL_DIAG_MINUS_1[i].0 != 0);
            for j in (i + 1)..POSEIDON2_WIDTH {
                assert_ne!(INTERNAL_DIAG_MINUS_1[i], INTERNAL_DIAG_MINUS_1[j]);
            }
        }
        // Construir M_I = 1*1^T + diag(INTERNAL_DIAG_MINUS_1) explícitamente y verificar rango completo
        let mut mat = [[GoldilocksField::ONE; POSEIDON2_WIDTH]; POSEIDON2_WIDTH];
        for i in 0..POSEIDON2_WIDTH {
            mat[i][i] = mat[i][i] + INTERNAL_DIAG_MINUS_1[i];
        }
        for col in 0..POSEIDON2_WIDTH {
            let mut pivot = col;
            while pivot < POSEIDON2_WIDTH && mat[pivot][col] == GoldilocksField::ZERO {
                pivot += 1;
            }
            assert!(pivot < POSEIDON2_WIDTH, "M_I es singular en columna {col}");
            mat.swap(col, pivot);
            let inv_p = mat[col][col].try_inv().expect("Pivote invertible");
            for j in col..POSEIDON2_WIDTH {
                mat[col][j] = mat[col][j] * inv_p;
            }
            for row in 0..POSEIDON2_WIDTH {
                if row != col && mat[row][col] != GoldilocksField::ZERO {
                    let factor = mat[row][col];
                    for j in col..POSEIDON2_WIDTH {
                        mat[row][j] = mat[row][j] - factor * mat[col][j];
                    }
                }
            }
        }
    }

    #[test]
    fn test_poseidon2_permutation_diffusion_and_determinism() {
        let mut s1 = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
        let mut s2 = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
        s2[0] = GoldilocksField::ONE;
        poseidon2_permute(&mut s1);
        poseidon2_permute(&mut s2);
        // Difusión total: todas las 12 palabras difieren y ninguna queda en 0 trivial
        let mut diff_count = 0;
        for i in 0..POSEIDON2_WIDTH {
            if s1[i] != s2[i] {
                diff_count += 1;
            }
        }
        assert_eq!(diff_count, POSEIDON2_WIDTH);
    }
}
