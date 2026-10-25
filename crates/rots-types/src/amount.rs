//! Tipo Amount que encapsula las unidades atómicas con 8 decimales.

use core::fmt;
use core::str::FromStr;

use crate::error::TypesError;

/// Representa una cantidad de saldo en unidades atómicas (1 token = 10^8 unidades atómicas).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Amount(pub u64);

impl Amount {
    pub const ZERO: Self = Self(0);
    pub const DECIMALS: u32 = 8;
    pub const ATOMIC_UNITS_PER_TOKEN: u64 = 100_000_000;

    /// Crea un monto directamente desde unidades atómicas.
    #[inline]
    pub const fn from_atomic(units: u64) -> Self {
        Self(units)
    }

    /// Crea un monto a partir de una cantidad entera de tokens.
    pub fn from_tokens(tokens: u64) -> Result<Self, TypesError> {
        tokens
            .checked_mul(Self::ATOMIC_UNITS_PER_TOKEN)
            .map(Self)
            .ok_or(TypesError::ArithmeticOverflow)
    }

    /// Devuelve las unidades atómicas internas.
    #[inline]
    pub const fn as_atomic(&self) -> u64 {
        self.0
    }

    /// Suma con verificación de desbordamiento.
    #[inline]
    pub fn checked_add(self, other: Self) -> Result<Self, TypesError> {
        self.0
            .checked_add(other.0)
            .map(Self)
            .ok_or(TypesError::ArithmeticOverflow)
    }

    /// Resta con verificación de subdesbordamiento.
    #[inline]
    pub fn checked_sub(self, other: Self) -> Result<Self, TypesError> {
        self.0
            .checked_sub(other.0)
            .map(Self)
            .ok_or(TypesError::ArithmeticUnderflow)
    }

    /// Multiplicación escalar con verificación de desbordamiento.
    #[inline]
    pub fn checked_mul(self, scalar: u64) -> Result<Self, TypesError> {
        self.0
            .checked_mul(scalar)
            .map(Self)
            .ok_or(TypesError::ArithmeticOverflow)
    }

    /// División escalar entera con verificación de división por cero.
    #[inline]
    pub fn checked_div(self, divisor: u64) -> Result<Self, TypesError> {
        if divisor == 0 {
            return Err(TypesError::DivisionByZero);
        }
        Ok(Self(self.0 / divisor))
    }

    /// Suma saturante.
    #[inline]
    pub fn saturating_add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }

    /// Resta saturante.
    #[inline]
    pub fn saturating_sub(self, other: Self) -> Self {
        Self(self.0.saturating_sub(other.0))
    }

    /// Comprueba si el monto es estrictamente cero.
    #[inline]
    pub const fn is_zero(&self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.0 / Self::ATOMIC_UNITS_PER_TOKEN;
        let frac = self.0 % Self::ATOMIC_UNITS_PER_TOKEN;
        write!(f, "{whole}.{frac:08}")
    }
}

impl FromStr for Amount {
    type Err = TypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() {
            return Err(TypesError::InvalidAmountString);
        }

        let parts: Vec<&str> = s.split('.').collect();
        match parts.len() {
            1 => {
                let whole: u64 = parts[0].parse().map_err(|_| TypesError::InvalidAmountString)?;
                Self::from_tokens(whole)
            }
            2 => {
                let whole: u64 = parts[0].parse().map_err(|_| TypesError::InvalidAmountString)?;
                let frac_str = parts[1];
                if frac_str.len() > 8 {
                    return Err(TypesError::InvalidAmountString);
                }

                let mut padded = String::from(frac_str);
                while padded.len() < 8 {
                    padded.push('0');
                }
                let frac: u64 = padded.parse().map_err(|_| TypesError::InvalidAmountString)?;

                let whole_atomic = whole
                    .checked_mul(Self::ATOMIC_UNITS_PER_TOKEN)
                    .ok_or(TypesError::ArithmeticOverflow)?;
                let total = whole_atomic
                    .checked_add(frac)
                    .ok_or(TypesError::ArithmeticOverflow)?;

                Ok(Self(total))
            }
            _ => Err(TypesError::InvalidAmountString),
        }
    }
}
