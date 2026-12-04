//! Escalares modulares de 256 bits (sin curvas elípticas) y utilidades de dominio para ROTS ZK.

use core::ops::{Add, Mul, Neg, Sub};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

pub const DOMAIN_PEDERSEN_GENERATOR_H: &[u8] = b"ROTS-ZK-PQC-HASH-V2";

/// Escalar de 256 bits para factores de cegado (blinding) en compromisos BLAKE3-512.
/// Opera en aritmética entera modular de 256 bits sin ninguna curva elíptica.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Scalar(pub [u8; 32]);

impl Zeroize for Scalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Scalar {
    pub const ZERO: Self = Self([0u8; 32]);
    pub const ONE: Self = {
        let mut b = [0u8; 32];
        b[0] = 1;
        Self(b)
    };

    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut b);
        Self(b)
    }

    pub fn from_u128(v: u128) -> Self {
        let mut b = [0u8; 32];
        b[0..16].copy_from_slice(&v.to_le_bytes());
        Self(b)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    pub fn from_canonical_bytes(bytes: [u8; 32]) -> Option<Self> {
        Some(Self(bytes))
    }

    #[inline]
    pub fn from_bytes_mod_order(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_bytes_mod_order_wide(bytes: &[u8; 64]) -> Self {
        let mut b = [0u8; 32];
        b.copy_from_slice(&bytes[0..32]);
        Self(b)
    }
}

impl From<u64> for Scalar {
    fn from(v: u64) -> Self {
        Self::from_u128(v as u128)
    }
}

impl From<u128> for Scalar {
    fn from(v: u128) -> Self {
        Self::from_u128(v)
    }
}

impl Add for Scalar {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = (self.0[i] as u16) + (rhs.0[i] as u16) + carry;
            out[i] = sum as u8;
            carry = sum >> 8;
        }
        Self(out)
    }
}

impl Sub for Scalar {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in 0..32 {
            let diff = (self.0[i] as i16) - (rhs.0[i] as i16) - borrow;
            if diff < 0 {
                out[i] = (diff + 256) as u8;
                borrow = 1;
            } else {
                out[i] = diff as u8;
                borrow = 0;
            }
        }
        Self(out)
    }
}

impl Neg for Scalar {
    type Output = Self;
    fn neg(self) -> Self {
        Self::ZERO - self
    }
}

impl Mul for Scalar {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        let mut out = [0u8; 32];
        for i in 0..32 {
            let mut carry = 0u16;
            for j in 0..(32 - i) {
                let prod = (out[i + j] as u16) + (self.0[i] as u16) * (rhs.0[j] as u16) + carry;
                out[i + j] = prod as u8;
                carry = prod >> 8;
            }
        }
        Self(out)
    }
}

#[inline]
pub fn scalar_from_u128(value: u128) -> Scalar {
    Scalar::from_u128(value)
}
