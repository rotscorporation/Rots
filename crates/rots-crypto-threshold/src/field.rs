//! Aritmética de cuerpo finito primo F_p (p = 2^255 - 19) en Rust puro y tiempo constante.
//!
//! Reemplaza por completo la aritmética de escalares sobre curvas elípticas (Ristretto255),
//! eliminando toda dependencia de logaritmo discreto en grupos elípticos.

use core::ops::{Add, Mul, Neg, Sub};
use rand_core::{CryptoRng, RngCore};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// Elemento del cuerpo finito primo F_p con p = 2^255 - 19, representado en 4 limbs de 64 bits little-endian.
#[derive(Copy, Clone, Debug, Default)]
pub struct FieldElement(pub [u64; 4]);

impl Zeroize for FieldElement {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// p = 2^255 - 19 en little-endian: [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]
const P: [u64; 4] = [
    0xffff_ffff_ffff_ffed,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
];

/// p - 2 para inversión modular mediante Pequeño Teorema de Fermat (a^(p-2) mod p).
const P_MINUS_2: [u64; 4] = [
    0xffff_ffff_ffff_ffeb,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
];

impl PartialEq for FieldElement {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for FieldElement {}

impl ConstantTimeEq for FieldElement {
    fn ct_eq(&self, other: &Self) -> Choice {
        let a = self.reduce();
        let b = other.reduce();
        a.0[0].ct_eq(&b.0[0])
            & a.0[1].ct_eq(&b.0[1])
            & a.0[2].ct_eq(&b.0[2])
            & a.0[3].ct_eq(&b.0[3])
    }
}

impl ConditionallySelectable for FieldElement {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self([
            u64::conditional_select(&a.0[0], &b.0[0], choice),
            u64::conditional_select(&a.0[1], &b.0[1], choice),
            u64::conditional_select(&a.0[2], &b.0[2], choice),
            u64::conditional_select(&a.0[3], &b.0[3], choice),
        ])
    }
}

impl FieldElement {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);

    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    /// Genera un elemento aleatorio uniforme en F_p (usando 512 bits reducidos mod p para evitar sesgo).
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut wide = [0u8; 64];
        rng.fill_bytes(&mut wide);
        let res = Self::from_bytes_wide(&wide);
        wide.zeroize();
        res
    }

    /// Reduce 64 bytes little-endian módulo p = 2^255 - 19.
    pub fn from_bytes_wide(bytes: &[u8; 64]) -> Self {
        let mut lo = [0u64; 4];
        let mut hi = [0u64; 4];
        for i in 0..4 {
            lo[i] = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
            hi[i] = u64::from_le_bytes(bytes[32 + i * 8..32 + (i + 1) * 8].try_into().unwrap());
        }
        // 2^256 ≡ 38 (mod 2^255 - 19)
        let lo_fe = Self(lo).reduce();
        let hi_fe = Self(hi).reduce();
        let thirty_eight = Self::from_u64(38);
        lo_fe + (hi_fe * thirty_eight)
    }

    /// Construye desde 32 bytes little-endian (enmascara el bit 255 si es necesario y reduce mod p).
    pub fn from_bytes_mod_order(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            limbs[i] = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        let bit255 = limbs[3] >> 63;
        limbs[3] &= 0x7fff_ffff_ffff_ffff;
        let base = Self(limbs).reduce();
        // Si el bit 255 estaba encendido, sumar 2^255 ≡ 19 (mod p)
        let extra = Self::conditional_select(&Self::ZERO, &Self::from_u64(19), Choice::from(bit255 as u8));
        base + extra
    }

    /// Deserializa verificando estrictamente que el valor sea canónico (< p).
    pub fn from_canonical_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            limbs[i] = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        // Comprobar limbs < P
        let mut borrow = 0u64;
        for i in 0..4 {
            let (_, b1) = limbs[i].overflowing_sub(P[i]);
            let (d2, b2) = limbs[i].wrapping_sub(P[i]).overflowing_sub(borrow);
            let _ = d2;
            borrow = (b1 as u64) | (b2 as u64);
        }
        // Si hubo borrow al restar P, entonces limbs < P
        if borrow == 1 {
            Some(Self(limbs))
        } else {
            None
        }
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        let r = self.reduce();
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&r.0[i].to_le_bytes());
        }
        out
    }

    /// Reduce a forma canónica en [0, p - 1].
    pub fn reduce(&self) -> Self {
        // Primero plegar bit 255+ en tiempo constante (sin ramas dependientes de datos)
        let mut t = self.0;
        let top = t[3] >> 63;
        t[3] &= 0x7fff_ffff_ffff_ffff;
        let mut carry = top * 19;
        for limb in &mut t {
            let sum = (*limb as u128) + (carry as u128);
            *limb = sum as u64;
            carry = (sum >> 64) as u64;
        }
        // Segunda pasada incondicional en tiempo constante para absorber cualquier acarreo
        let top2 = t[3] >> 63;
        t[3] &= 0x7fff_ffff_ffff_ffff;
        let mut c2 = (carry * 2 + top2) * 19;
        for limb in &mut t {
            let sum = (*limb as u128) + (c2 as u128);
            *limb = sum as u64;
            c2 = (sum >> 64) as u64;
        }

        // Restar P condicionalmente si t >= P
        let mut sub = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let diff = (t[i] as u128).wrapping_sub(P[i] as u128).wrapping_sub(borrow);
            sub[i] = diff as u64;
            borrow = (diff >> 127) & 1;
        }
        let use_sub = Choice::from((1 - borrow) as u8);
        Self::conditional_select(&Self(t), &Self(sub), use_sub)
    }

    /// Inverso multiplicativo en F_p mediante exponenciación binaria a^(p-2) mod p.
    pub fn invert(&self) -> Self {
        let mut res = Self::ONE;
        let mut base = self.reduce();
        for limb_idx in 0..4 {
            let limb = P_MINUS_2[limb_idx];
            for bit in 0..64 {
                let flag = Choice::from(((limb >> bit) & 1) as u8);
                let prod = res * base;
                res = Self::conditional_select(&res, &prod, flag);
                base = base * base;
            }
        }
        res
    }
}

impl Add for FieldElement {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        let a = self.reduce();
        let b = rhs.reduce();
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = (a.0[i] as u128) + (b.0[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        // Si hubo carry en bit 256, 2^256 ≡ 38 (mod p)
        let mut c2 = carry * 38;
        for limb in &mut out {
            let sum = (*limb as u128) + c2;
            *limb = sum as u64;
            c2 = sum >> 64;
        }
        Self(out).reduce()
    }
}

impl Sub for FieldElement {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        let a = self.reduce();
        let b = rhs.reduce();
        // Calcular a + (P - b)
        let mut p_minus_b = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let diff = (P[i] as u128).wrapping_sub(b.0[i] as u128).wrapping_sub(borrow);
            p_minus_b[i] = diff as u64;
            borrow = (diff >> 127) & 1;
        }
        a + Self(p_minus_b)
    }
}

impl Neg for FieldElement {
    type Output = Self;

    fn neg(self) -> Self {
        Self::ZERO - self
    }
}

impl Mul for FieldElement {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        let a = self.reduce();
        let b = rhs.reduce();
        let mut t = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let sum = (t[i + j] as u128)
                    + (a.0[i] as u128) * (b.0[j] as u128)
                    + carry;
                t[i + j] = sum as u64;
                carry = sum >> 64;
            }
            t[i + 4] = carry as u64;
        }

        // Reducir t[4..8] * 2^256 ≡ t[4..8] * 38 (mod 2^255 - 19)
        let mut r = [0u128; 4];
        for i in 0..4 {
            r[i] = (t[i] as u128) + (t[i + 4] as u128) * 38;
        }

        let mut out = [0u64; 4];
        let mut c = 0u128;
        for i in 0..4 {
            let sum = r[i] + c;
            out[i] = sum as u64;
            c = sum >> 64;
        }
        // Plegar acarreo final c * 38 en tiempo constante (dos pasadas incondicionales)
        let mut c2 = c * 38;
        for limb in &mut out {
            let sum = (*limb as u128) + c2;
            *limb = sum as u64;
            c2 = sum >> 64;
        }
        let mut c3 = c2 * 38;
        for limb in &mut out {
            let sum = (*limb as u128) + c3;
            *limb = sum as u64;
            c3 = sum >> 64;
        }
        Self(out).reduce()
    }
}
