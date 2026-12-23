//! Aritmética del cuerpo finito Goldilocks ($p = 2^{64} - 2^{32} + 1$), su extensión cuadrática
//! $\mathbb{F}_{p^2} = \mathbb{F}_p[u]/(u^2 - 7)$ y NTT radix-2 en Rust puro.
//!
//! Campo estándar para pruebas STARK / FRI de alta velocidad sin curvas elípticas.

use core::ops::{Add, Mul, Neg, Sub};
use std::sync::OnceLock;

use crate::error::ZkError;
#[cfg(not(target_arch = "wasm32"))]
use crate::stark::fri_ext2::parallel_threads;

/// Primo Goldilocks: p = 2^64 - 2^32 + 1 = 0xFFFFFFFF00000001
pub const GOLDILOCKS_MODULUS: u64 = 0xFFFF_FFFF_0000_0001;

/// 2^32 - 1 (identidad clave: 2^64 ≡ 2^32 - 1 mod p)
const EPSILON: u64 = 0xFFFF_FFFF;

/// Generador multiplicativo estándar de F_p^* para Goldilocks.
/// Además, 7 es no-residuo cuadrático módulo p, por lo que u^2 - 7 es irreducible sobre F_p.
pub const GOLDILOCKS_GENERATOR: u64 = 7;

/// No-residuo cuadrático W = 7 para la extensión F_{p^2} = F_p[u] / (u^2 - W).
pub const EXT2_NON_RESIDUE: GoldilocksField = GoldilocksField(7);

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct GoldilocksField(pub u64);

impl zeroize::Zeroize for GoldilocksField {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// Contenedor RAII para matrices de traza STARK que zeroiza cada columna al salir de ámbito (AUD9-M04 / AUD10-M04).
pub struct ZeroizingTraceMatrix(pub Vec<Vec<GoldilocksField>>);

impl core::ops::Deref for ZeroizingTraceMatrix {
    type Target = [Vec<GoldilocksField>];
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl core::ops::DerefMut for ZeroizingTraceMatrix {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingTraceMatrix {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for col in &mut self.0 {
            col.zeroize();
        }
    }
}

/// Contenedor RAII para matrices sobre `GoldilocksExt2` que zeroiza cada columna al salir de ámbito (AUD10-M04).
pub struct ZeroizingExt2Matrix(pub Vec<Vec<GoldilocksExt2>>);

impl core::ops::Deref for ZeroizingExt2Matrix {
    type Target = [Vec<GoldilocksExt2>];
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl core::ops::DerefMut for ZeroizingExt2Matrix {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingExt2Matrix {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for col in &mut self.0 {
            col.zeroize();
        }
    }
}

impl GoldilocksField {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    #[inline]
    pub const fn new(val: u64) -> Self {
        if val >= GOLDILOCKS_MODULUS {
            Self(val - GOLDILOCKS_MODULUS)
        } else {
            Self(val)
        }
    }

    /// Construye un elemento validando que el valor sea estrictamente canónico (< p).
    #[inline]
    pub const fn from_canonical_u64(val: u64) -> Option<Self> {
        if val < GOLDILOCKS_MODULUS {
            Some(Self(val))
        } else {
            None
        }
    }

    #[inline]
    pub const fn as_u64(&self) -> u64 {
        self.0
    }

    #[inline]
    pub fn to_le_bytes(&self) -> [u8; 8] {
        self.0.to_le_bytes()
    }

    #[inline]
    pub fn from_le_bytes(bytes: &[u8; 8]) -> Self {
        Self::new(u64::from_le_bytes(*bytes) % GOLDILOCKS_MODULUS)
    }

    /// Deserializa validando representación canónica estricta (< GOLDILOCKS_MODULUS).
    #[inline]
    pub fn try_from_le_bytes(bytes: &[u8; 8]) -> Result<Self, ZkError> {
        let raw = u64::from_le_bytes(*bytes);
        Self::from_canonical_u64(raw).ok_or_else(|| {
            ZkError::Serialization("Elemento GoldilocksField no canónico (>= p)".into())
        })
    }

    /// Reduce un u128 módulo p = 2^64 - 2^32 + 1 usando identidades de Goldilocks.
    #[inline]
    pub const fn reduce_u128(x: u128) -> Self {
        let lo = x as u64;
        let hi = (x >> 64) as u64;
        let hi_lo = hi & EPSILON;
        let hi_hi = hi >> 32;

        // lo - hi_hi (mod p)
        let (t0, borrow) = lo.overflowing_sub(hi_hi);
        let t1 = if borrow {
            t0.wrapping_add(GOLDILOCKS_MODULUS)
        } else {
            t0
        };

        // t1 + hi_lo * (2^32 - 1)
        let term = (hi_lo as u128) * (EPSILON as u128);
        let sum = (t1 as u128) + term;
        let s_lo = sum as u64;
        let s_hi = (sum >> 64) as u64;

        // s_hi es como máximo 1 o 2
        let (r, carry) = s_lo.overflowing_add(s_hi * EPSILON);
        let r2 = if carry { r.wrapping_add(EPSILON) } else { r };
        Self::new(r2)
    }

    #[inline]
    pub fn square(self) -> Self {
        self * self
    }

    /// S-box x^7 utilizada en Poseidon2 sobre Goldilocks.
    #[inline]
    pub fn pow7(self) -> Self {
        let x2 = self.square();
        let x3 = x2 * self;
        let x4 = x2.square();
        x4 * x3
    }

    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut res = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                res = res * base;
            }
            base = base * base;
            exp >>= 1;
        }
        res
    }

    #[inline]
    pub fn inv(self) -> Self {
        self.try_inv()
            .expect("No existe inverso de 0 en Goldilocks")
    }

    #[inline]
    pub fn try_inv(self) -> Option<Self> {
        if self.0 == 0 {
            None
        } else {
            Some(self.pow(GOLDILOCKS_MODULUS - 2))
        }
    }

    /// Raíz primitiva n-ésima de la unidad para `n` potencia de 2 (hasta 2^32).
    pub fn primitive_root_of_unity(n: usize) -> Self {
        assert!(n.is_power_of_two() && n > 0);
        let exp = (GOLDILOCKS_MODULUS - 1) / (n as u64);
        Self(GOLDILOCKS_GENERATOR).pow(exp)
    }
}

impl Add for GoldilocksField {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        let (sum, carry) = self.0.overflowing_add(rhs.0);
        let res = if carry { sum.wrapping_add(EPSILON) } else { sum };
        Self::new(res)
    }
}

impl Sub for GoldilocksField {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        let (diff, borrow) = self.0.overflowing_sub(rhs.0);
        let res = if borrow {
            diff.wrapping_add(GOLDILOCKS_MODULUS)
        } else {
            diff
        };
        Self::new(res)
    }
}

impl Neg for GoldilocksField {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        if self.0 == 0 {
            Self::ZERO
        } else {
            Self(GOLDILOCKS_MODULUS - self.0)
        }
    }
}

impl Mul for GoldilocksField {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self::reduce_u128((self.0 as u128) * (rhs.0 as u128))
    }
}

/// Elemento del cuerpo de extensión cuadrática $\mathbb{F}_{p^2} = \mathbb{F}_p[u] / (u^2 - 7)$.
/// Representa `c0 + c1 * u`, proporcionando 128 bits de entropía para desafíos Fiat-Shamir,
/// muestreo Out-of-Domain (DEEP-ALI) y plegado FRI.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct GoldilocksExt2 {
    pub c0: GoldilocksField,
    pub c1: GoldilocksField,
}

impl zeroize::Zeroize for GoldilocksExt2 {
    #[inline]
    fn zeroize(&mut self) {
        self.c0.zeroize();
        self.c1.zeroize();
    }
}

impl GoldilocksExt2 {
    pub const ZERO: Self = Self {
        c0: GoldilocksField::ZERO,
        c1: GoldilocksField::ZERO,
    };
    pub const ONE: Self = Self {
        c0: GoldilocksField::ONE,
        c1: GoldilocksField::ZERO,
    };

    #[inline]
    pub const fn new(c0: GoldilocksField, c1: GoldilocksField) -> Self {
        Self { c0, c1 }
    }

    #[inline]
    pub const fn from_base(c0: GoldilocksField) -> Self {
        Self {
            c0,
            c1: GoldilocksField::ZERO,
        }
    }

    #[inline]
    pub const fn from_u64(val: u64) -> Self {
        Self::from_base(GoldilocksField::new(val))
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        self.c0 == GoldilocksField::ZERO && self.c1 == GoldilocksField::ZERO
    }

    #[inline]
    pub fn mul_base(self, rhs: GoldilocksField) -> Self {
        Self {
            c0: self.c0 * rhs,
            c1: self.c1 * rhs,
        }
    }

    #[inline]
    pub fn square(self) -> Self {
        let a0_sq = self.c0.square();
        let a1_sq = self.c1.square();
        let cross = self.c0 * self.c1;
        Self {
            c0: a0_sq + EXT2_NON_RESIDUE * a1_sq,
            c1: cross + cross,
        }
    }

    #[inline]
    pub fn pow7(self) -> Self {
        let x2 = self.square();
        let x3 = x2 * self;
        let x4 = x2.square();
        x4 * x3
    }

    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut res = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                res = res * base;
            }
            base = base.square();
            exp >>= 1;
        }
        res
    }

    /// Inverso multiplicativo en $\mathbb{F}_{p^2}$:
    /// $(a_0 + a_1 u)^{-1} = \frac{a_0 - a_1 u}{a_0^2 - 7 a_1^2}$.
    #[inline]
    pub fn try_inv(self) -> Option<Self> {
        let norm = self.c0.square() - EXT2_NON_RESIDUE * self.c1.square();
        let norm_inv = norm.try_inv()?;
        Some(Self {
            c0: self.c0 * norm_inv,
            c1: -self.c1 * norm_inv,
        })
    }

    #[inline]
    pub fn inv(self) -> Self {
        self.try_inv()
            .expect("No existe inverso de 0 en GoldilocksExt2")
    }

    #[inline]
    pub fn to_le_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.c0.to_le_bytes());
        out[8..16].copy_from_slice(&self.c1.to_le_bytes());
        out
    }

    #[inline]
    pub fn try_from_le_bytes(bytes: &[u8; 16]) -> Result<Self, ZkError> {
        let c0 = GoldilocksField::try_from_le_bytes(bytes[0..8].try_into().unwrap())?;
        let c1 = GoldilocksField::try_from_le_bytes(bytes[8..16].try_into().unwrap())?;
        Ok(Self { c0, c1 })
    }
}

impl From<GoldilocksField> for GoldilocksExt2 {
    #[inline]
    fn from(v: GoldilocksField) -> Self {
        Self::from_base(v)
    }
}

impl Add for GoldilocksExt2 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 + rhs.c0,
            c1: self.c1 + rhs.c1,
        }
    }
}

impl Sub for GoldilocksExt2 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 - rhs.c0,
            c1: self.c1 - rhs.c1,
        }
    }
}

impl Neg for GoldilocksExt2 {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        Self {
            c0: -self.c0,
            c1: -self.c1,
        }
    }
}

impl Mul for GoldilocksExt2 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let a0b0 = self.c0 * rhs.c0;
        let a1b1 = self.c1 * rhs.c1;
        let a0b1 = self.c0 * rhs.c1;
        let a1b0 = self.c1 * rhs.c0;
        Self {
            c0: a0b0 + EXT2_NON_RESIDUE * a1b1,
            c1: a0b1 + a1b0,
        }
    }
}

/// Umbral mínimo de tamaño de dominio para paralelizar las capas superiores de la NTT.
pub const NTT_PAR_THRESHOLD: usize = 8192;

/// Máximo `log2(len)` cacheado en `OnceLock` (hasta $2^{26} = 67.108.864$ elementos).
const MAX_CACHED_NTT_LOG: usize = 26;

static FWD_TWIDDLES: [OnceLock<Vec<GoldilocksField>>; MAX_CACHED_NTT_LOG + 1] =
    [const { OnceLock::new() }; MAX_CACHED_NTT_LOG + 1];
static INV_TWIDDLES: [OnceLock<Vec<GoldilocksField>>; MAX_CACHED_NTT_LOG + 1] =
    [const { OnceLock::new() }; MAX_CACHED_NTT_LOG + 1];

/// Devuelve (y cachea en `OnceLock`) las `len / 2` raíces de la unidad para la etapa `len = 1 << stage_log`.
#[inline]
fn cached_twiddles(stage_log: usize, inverse: bool) -> &'static [GoldilocksField] {
    let table = if inverse {
        &INV_TWIDDLES[stage_log]
    } else {
        &FWD_TWIDDLES[stage_log]
    };
    table
        .get_or_init(|| {
            let len = 1usize << stage_log;
            let half = len >> 1;
            let mut wlen = GoldilocksField::primitive_root_of_unity(len);
            if inverse {
                wlen = wlen.inv();
            }
            let mut tw = Vec::with_capacity(half);
            let mut w = GoldilocksField::ONE;
            for _ in 0..half {
                tw.push(w);
                w = w * wlen;
            }
            tw
        })
        .as_slice()
}

/// Permutación bit-reversal in-place sobre un slice de longitud potencia de 2.
#[inline]
fn bit_reverse_permute(values: &mut [GoldilocksField]) {
    let n = values.len();
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            values.swap(i, j);
        }
    }
}

/// Aplica una etapa Cooley-Tukey secuencial sobre `values` usando `twiddles` precalculados.
#[inline]
fn ntt_stage_seq(values: &mut [GoldilocksField], len: usize, twiddles: &[GoldilocksField]) {
    let half = len >> 1;
    for block in values.chunks_exact_mut(len) {
        let (left, right) = block.split_at_mut(half);
        for ((u_ref, v_ref), &w) in left.iter_mut().zip(right.iter_mut()).zip(twiddles.iter()) {
            let u = *u_ref;
            let v = *v_ref * w;
            *u_ref = u + v;
            *v_ref = u - v;
        }
    }
}

/// NTT radix-2 secuencial de referencia in-place sobre Goldilocks (con caché de twiddles).
pub fn ntt_sequential(values: &mut [GoldilocksField], inverse: bool) {
    let n = values.len();
    assert!(n.is_power_of_two());
    if n <= 1 {
        return;
    }

    bit_reverse_permute(values);

    let log_n = n.trailing_zeros() as usize;
    for stage_log in 1..=log_n {
        let len = 1usize << stage_log;
        if stage_log <= MAX_CACHED_NTT_LOG {
            let tw = cached_twiddles(stage_log, inverse);
            ntt_stage_seq(values, len, tw);
        } else {
            let mut wlen = GoldilocksField::primitive_root_of_unity(len);
            if inverse {
                wlen = wlen.inv();
            }
            let half = len >> 1;
            for block in values.chunks_exact_mut(len) {
                let (left, right) = block.split_at_mut(half);
                let mut w = GoldilocksField::ONE;
                for (u_ref, v_ref) in left.iter_mut().zip(right.iter_mut()) {
                    let u = *u_ref;
                    let v = *v_ref * w;
                    *u_ref = u + v;
                    *v_ref = u - v;
                    w = w * wlen;
                }
            }
        }
    }

    if inverse {
        let n_inv = GoldilocksField::new(n as u64).inv();
        for x in values.iter_mut() {
            *x = *x * n_inv;
        }
    }
}

/// Transformada Teórica de Números (NTT) radix-2 in-place sobre Goldilocks.
///
/// Utiliza tablas de *twiddle factors* cacheadas en `OnceLock` y paralelismo multi-hilo
/// mediante `std::thread::scope` cuando `n >= 8.192` (en arquitecturas distintas a `wasm32`).
pub fn ntt(values: &mut [GoldilocksField], inverse: bool) {
    let n = values.len();
    assert!(n.is_power_of_two());
    if n <= 1 {
        return;
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let threads = parallel_threads();
        let log_n = n.trailing_zeros() as usize;
        if threads > 1 && n >= NTT_PAR_THRESHOLD && log_n <= MAX_CACHED_NTT_LOG {
            // Pre-inicializar twiddles de todas las etapas antes de entrar en la región paralela.
            for stage_log in 1..=log_n {
                let _ = cached_twiddles(stage_log, inverse);
            }

            bit_reverse_permute(values);

            // Fase 1: etapas inferiores en sub-bloques contiguos independientes (máxima localidad L1/L2).
            let sub_blocks = (1usize << threads.ilog2()).min(n / 64).max(1);
            let sub_len = n / sub_blocks;
            let sub_log = sub_len.trailing_zeros() as usize;

            if sub_blocks > 1 && sub_log >= 1 {
                std::thread::scope(|s| {
                    for chunk in values.chunks_exact_mut(sub_len) {
                        s.spawn(move || {
                            for stage_log in 1..=sub_log {
                                let len = 1usize << stage_log;
                                let tw = cached_twiddles(stage_log, inverse);
                                ntt_stage_seq(chunk, len, tw);
                            }
                        });
                    }
                });
            } else {
                for stage_log in 1..=sub_log {
                    let len = 1usize << stage_log;
                    let tw = cached_twiddles(stage_log, inverse);
                    ntt_stage_seq(values, len, tw);
                }
            }

            // Fase 2: etapas superiores de mariposas Cooley-Tukey (len > sub_len) en paralelo.
            for stage_log in (sub_log + 1)..=log_n {
                let len = 1usize << stage_log;
                let half = len >> 1;
                let tw = cached_twiddles(stage_log, inverse);
                let num_blocks = n / len;
                let workers_per_block = (threads / num_blocks).max(1);
                let k_chunk = half.div_ceil(workers_per_block);

                std::thread::scope(|s| {
                    for block in values.chunks_exact_mut(len) {
                        let (left, right) = block.split_at_mut(half);
                        for ((l_part, r_part), tw_part) in left
                            .chunks_mut(k_chunk)
                            .zip(right.chunks_mut(k_chunk))
                            .zip(tw.chunks(k_chunk))
                        {
                            s.spawn(move || {
                                for ((u_ref, v_ref), &w) in
                                    l_part.iter_mut().zip(r_part.iter_mut()).zip(tw_part.iter())
                                {
                                    let u = *u_ref;
                                    let v = *v_ref * w;
                                    *u_ref = u + v;
                                    *v_ref = u - v;
                                }
                            });
                        }
                    }
                });
            }

            if inverse {
                let n_inv = GoldilocksField::new(n as u64).inv();
                let chunk_sz = n.div_ceil(threads);
                std::thread::scope(|s| {
                    for part in values.chunks_mut(chunk_sz) {
                        s.spawn(move || {
                            for x in part.iter_mut() {
                                *x = *x * n_inv;
                            }
                        });
                    }
                });
            }
            return;
        }
    }

    ntt_sequential(values, inverse);
}

/// Ejecuta dos NTTs sobre `c0` y `c1` (en paralelo si el tamaño es mediano y no satura hilos por sí solo).
#[inline]
fn ntt_pair(c0: &mut [GoldilocksField], c1: &mut [GoldilocksField], inverse: bool) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let n = c0.len();
        if parallel_threads() > 1 && n >= 1024 && n < NTT_PAR_THRESHOLD {
            std::thread::scope(|s| {
                s.spawn(|| ntt(c0, inverse));
                ntt(c1, inverse);
            });
            return;
        }
    }
    ntt(c0, inverse);
    ntt(c1, inverse);
}

/// NTT radix-2 secuencial de referencia sobre $\mathbb{F}_{p^2}$.
pub fn ntt_ext2_sequential(values: &mut [GoldilocksExt2], inverse: bool) {
    let n = values.len();
    let mut c0 = Vec::with_capacity(n);
    let mut c1 = Vec::with_capacity(n);
    for v in values.iter() {
        c0.push(v.c0);
        c1.push(v.c1);
    }
    ntt_sequential(&mut c0, inverse);
    ntt_sequential(&mut c1, inverse);
    for i in 0..n {
        values[i] = GoldilocksExt2::new(c0[i], c1[i]);
    }
}

/// NTT radix-2 sobre $\mathbb{F}_{p^2}$ (raíces de la unidad en $\mathbb{F}_p$).
pub fn ntt_ext2(values: &mut [GoldilocksExt2], inverse: bool) {
    let n = values.len();
    let mut c0 = Vec::with_capacity(n);
    let mut c1 = Vec::with_capacity(n);
    for v in values.iter() {
        c0.push(v.c0);
        c1.push(v.c1);
    }
    ntt_pair(&mut c0, &mut c1, inverse);
    for i in 0..n {
        values[i] = GoldilocksExt2::new(c0[i], c1[i]);
    }
}

/// Evalúa un polinomio en coeficientes sobre un dominio de tamaño `domain_size` (potencia de 2).
pub fn evaluate_polynomial_domain(
    coeffs: &[GoldilocksField],
    domain_size: usize,
) -> Vec<GoldilocksField> {
    assert!(domain_size.is_power_of_two() && coeffs.len() <= domain_size);
    let mut padded = vec![GoldilocksField::ZERO; domain_size];
    padded[..coeffs.len()].copy_from_slice(coeffs);
    ntt(&mut padded, false);
    padded
}

/// Interpola coeficientes a partir de evaluaciones sobre el dominio canónico de tamaño `values.len()`.
pub fn interpolate_domain(values: &[GoldilocksField]) -> Vec<GoldilocksField> {
    let mut coeffs = values.to_vec();
    ntt(&mut coeffs, true);
    coeffs
}

/// Evalúa un polinomio sobre $\mathbb{F}_p$ en el coset $g \cdot D$ de tamaño `domain_size`.
pub fn evaluate_coset_base(
    coeffs: &[GoldilocksField],
    domain_size: usize,
    shift: GoldilocksField,
) -> Vec<GoldilocksField> {
    assert!(domain_size.is_power_of_two() && coeffs.len() <= domain_size);
    let mut scaled = vec![GoldilocksField::ZERO; domain_size];
    let mut g_pow = GoldilocksField::ONE;
    for (i, &c) in coeffs.iter().enumerate() {
        scaled[i] = c * g_pow;
        g_pow = g_pow * shift;
    }
    ntt(&mut scaled, false);
    scaled
}

/// Evalúa un polinomio sobre $\mathbb{F}_{p^2}$ en el coset $g \cdot D$ de tamaño `domain_size`.
pub fn evaluate_coset_ext2(
    coeffs: &[GoldilocksExt2],
    domain_size: usize,
    shift: GoldilocksField,
) -> Vec<GoldilocksExt2> {
    assert!(domain_size.is_power_of_two() && coeffs.len() <= domain_size);
    let mut c0 = vec![GoldilocksField::ZERO; domain_size];
    let mut c1 = vec![GoldilocksField::ZERO; domain_size];
    let mut g_pow = GoldilocksField::ONE;
    for (i, &c) in coeffs.iter().enumerate() {
        c0[i] = c.c0 * g_pow;
        c1[i] = c.c1 * g_pow;
        g_pow = g_pow * shift;
    }
    ntt_pair(&mut c0, &mut c1, false);
    let mut out = Vec::with_capacity(domain_size);
    for i in 0..domain_size {
        out.push(GoldilocksExt2::new(c0[i], c1[i]));
    }
    out
}

/// Interpola un polinomio sobre $\mathbb{F}_{p^2}$ a partir de evaluaciones en el coset $g \cdot D$.
pub fn interpolate_coset_ext2(
    evals: &[GoldilocksExt2],
    shift: GoldilocksField,
) -> Vec<GoldilocksExt2> {
    let n = evals.len();
    let mut c0 = Vec::with_capacity(n);
    let mut c1 = Vec::with_capacity(n);
    for v in evals {
        c0.push(v.c0);
        c1.push(v.c1);
    }
    ntt_pair(&mut c0, &mut c1, true);
    let shift_inv = shift.inv();
    let mut g_inv_pow = GoldilocksField::ONE;
    let mut coeffs = Vec::with_capacity(n);
    for i in 0..n {
        coeffs.push(GoldilocksExt2::new(c0[i] * g_inv_pow, c1[i] * g_inv_pow));
        g_inv_pow = g_inv_pow * shift_inv;
    }
    coeffs
}

/// Evalúa un polinomio con coeficientes en $\mathbb{F}_p$ en un punto $z \in \mathbb{F}_{p^2}$ (Horner).
pub fn eval_base_poly_at_ext2(coeffs: &[GoldilocksField], z: GoldilocksExt2) -> GoldilocksExt2 {
    let mut acc = GoldilocksExt2::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * z + GoldilocksExt2::from_base(c);
    }
    acc
}

/// Evalúa un polinomio con coeficientes en $\mathbb{F}_{p^2}$ en un punto $z \in \mathbb{F}_{p^2}$ (Horner).
pub fn eval_ext2_poly_at_ext2(coeffs: &[GoldilocksExt2], z: GoldilocksExt2) -> GoldilocksExt2 {
    let mut acc = GoldilocksExt2::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * z + c;
    }
    acc
}

/// Evalúa el polinomio selector de Lagrange $L_k(z) = \frac{\omega^k}{N} \cdot \frac{z^N - 1}{z - \omega^k}$
/// en un punto fuera de dominio $z \in \mathbb{F}_{p^2} \setminus H$.
#[inline]
pub fn eval_lagrange_at_ext2(
    z: GoldilocksExt2,
    z_h_at_z: GoldilocksExt2,
    trace_len: usize,
    omega_k: GoldilocksField,
) -> GoldilocksExt2 {
    let n_inv = GoldilocksField::new(trace_len as u64).inv();
    let denom_inv = (z - GoldilocksExt2::from_base(omega_k)).inv();
    z_h_at_z.mul_base(omega_k * n_inv) * denom_inv
}

/// Inversión por lotes en $\mathbb{F}_{p^2}$ mediante el truco de Montgomery (1 sola inversión total
/// + $3n$ multiplicaciones). Devuelve `None` si algún elemento es cero (sin *panic*, cierra ZK-05 y ZK-08).
pub fn batch_inv_ext2(vals: &[GoldilocksExt2]) -> Option<Vec<GoldilocksExt2>> {
    if vals.is_empty() {
        return Some(Vec::new());
    }
    let mut prefix = Vec::with_capacity(vals.len());
    let mut acc = GoldilocksExt2::ONE;
    for &v in vals {
        if v.is_zero() {
            return None;
        }
        acc = acc * v;
        prefix.push(acc);
    }
    let mut inv_acc = acc.try_inv()?;
    let mut out = vec![GoldilocksExt2::ZERO; vals.len()];
    for i in (1..vals.len()).rev() {
        out[i] = inv_acc * prefix[i - 1];
        inv_acc = inv_acc * vals[i];
    }
    out[0] = inv_acc;
    Some(out)
}

/// Precalcula los primeros `limit` selectores de Lagrange $L_k(z)$ en $\mathbb{F}_{p^2}$
/// usando 1 única inversión en $\mathbb{F}_{p^2}$ y 1 única inversión de `N` (cierra DoS ZK-05).
pub fn batch_lagrange_at_ext2(
    z: GoldilocksExt2,
    z_h_at_z: GoldilocksExt2,
    trace_len: usize,
    limit: usize,
) -> Option<Vec<GoldilocksExt2>> {
    if limit == 0 {
        return Some(Vec::new());
    }
    let n_inv = GoldilocksField::new(trace_len as u64).try_inv()?;
    let omega_h = GoldilocksField::primitive_root_of_unity(trace_len);

    let mut omegas = Vec::with_capacity(limit);
    let mut denoms = Vec::with_capacity(limit);
    let mut wk = GoldilocksField::ONE;
    for _ in 0..limit {
        omegas.push(wk);
        denoms.push(z - GoldilocksExt2::from_base(wk));
        wk = wk * omega_h;
    }

    let inv_denoms = batch_inv_ext2(&denoms)?;
    let mut table = Vec::with_capacity(limit);
    for (wk, denom_inv) in omegas.into_iter().zip(inv_denoms.into_iter()) {
        table.push(z_h_at_z.mul_base(wk * n_inv) * denom_inv);
    }
    Some(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ntt_parallel_matches_sequential_exact() {
        for &n in &[8192usize, 16384, 32768] {
            let input: Vec<GoldilocksField> = (0..n)
                .map(|i| {
                    GoldilocksField::new(
                        (i as u64)
                            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                            .wrapping_add(1234567),
                    )
                })
                .collect();

            // Forward
            let mut seq = input.clone();
            let mut par = input.clone();
            ntt_sequential(&mut seq, false);
            ntt(&mut par, false);
            assert_eq!(seq, par, "Forward NTT mismatch for n={n}");

            // Inverse
            ntt_sequential(&mut seq, true);
            ntt(&mut par, true);
            assert_eq!(seq, par, "Inverse NTT mismatch for n={n}");
            assert_eq!(par, input, "NTT roundtrip mismatch for n={n}");
        }
    }

    #[test]
    fn test_ntt_ext2_parallel_matches_sequential_exact() {
        for &n in &[1024usize, 8192, 16384] {
            let input: Vec<GoldilocksExt2> = (0..n)
                .map(|i| {
                    GoldilocksExt2::new(
                        GoldilocksField::new((i as u64).wrapping_mul(17) + 3),
                        GoldilocksField::new((i as u64).wrapping_mul(31) + 11),
                    )
                })
                .collect();

            let mut seq = input.clone();
            let mut par = input.clone();
            ntt_ext2_sequential(&mut seq, false);
            ntt_ext2(&mut par, false);
            assert_eq!(seq, par, "Forward NTT ext2 mismatch for n={n}");

            ntt_ext2_sequential(&mut seq, true);
            ntt_ext2(&mut par, true);
            assert_eq!(seq, par, "Inverse NTT ext2 mismatch for n={n}");
            assert_eq!(par, input, "NTT ext2 roundtrip mismatch for n={n}");
        }
    }

    #[test]
    fn test_aud9_m04_goldilocks_zeroize_and_confidential_trace_cleanup() {
        use zeroize::Zeroize;

        let mut f = GoldilocksField::new(0x1234_5678_9ABC_DEF0);
        f.zeroize();
        assert_eq!(f, GoldilocksField::ZERO);

        let mut e = GoldilocksExt2::new(
            GoldilocksField::new(42),
            GoldilocksField::new(99),
        );
        e.zeroize();
        assert_eq!(e, GoldilocksExt2::ZERO);

        let mut cols = vec![vec![GoldilocksField::new(0xDEAD_BEEF); 16]; 4];
        for col in &mut cols {
            col.zeroize();
            assert!(col.iter().all(|v| *v == GoldilocksField::ZERO));
        }

        let trace = ZeroizingTraceMatrix(vec![vec![GoldilocksField::new(77); 8]; 2]);
        assert_eq!(trace.len(), 2);
        drop(trace);
    }
}
