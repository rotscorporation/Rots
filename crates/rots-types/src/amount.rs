//! Tipo Amount que encapsula las unidades monetarias con 18 decimales.
//!
//! Jerarquía canónica de denominaciones:
//! • 1 Kelly   = 1.000.000 Allianz (10^6 Allianz)
//! • 1 Sudaka  = 1.000.000 Kelly   = 1.000.000.000.000 Allianz (10^12 Allianz)
//! • 1 ROTS    = 1.000.000 Sudaka  = 1.000.000.000.000.000.000 Allianz (10^18 Allianz)

use core::fmt;
use core::str::FromStr;

use crate::error::TypesError;

/// Representa una cantidad de saldo en unidades indivisibles Allianz (1 ROTS = 10^18 Allianz).
///
/// Utiliza `u128` internamente, permitiendo representar hasta 3,4 × 10^38 Allianz
/// (capacidad suficiente para los 100.000.000 ROTS = 10^26 Allianz sin riesgo de overflow).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Amount(pub u128);

impl Amount {
    pub const ZERO: Self = Self(0);
    pub const DECIMALS: u32 = 18;

    /// 1 Kelly = 1.000.000 Allianz (10^6)
    pub const ALLIANZ_PER_KELLY: u128 = 1_000_000;
    /// 1 Sudaka = 1.000.000 Kelly (10^12 Allianz)
    pub const KELLY_PER_SUDAKA: u128 = 1_000_000;
    /// 1 ROTS = 1.000.000 Sudaka (10^18 Allianz)
    pub const SUDAKA_PER_ROTS: u128 = 1_000_000;

    /// 1 ROTS = 1.000.000.000.000.000.000 Allianz (10^18)
    pub const ALLIANZ_PER_ROTS: u128 = 1_000_000_000_000_000_000;

    /// Alias canónico para la unidad atómica mínima indivisible (Allianz)
    pub const ATOMIC_UNITS_PER_TOKEN: u128 = Self::ALLIANZ_PER_ROTS;

    /// Crea un monto directamente desde unidades Allianz (la unidad base mínima).
    #[inline]
    pub const fn from_allianz(units: u128) -> Self {
        Self(units)
    }

    /// Alias compatible con from_allianz.
    #[inline]
    pub const fn from_atomic(units: u128) -> Self {
        Self(units)
    }

    /// Crea un monto a partir de Kellys (1 Kelly = 10^6 Allianz).
    pub fn from_kelly(kellys: u128) -> Result<Self, TypesError> {
        kellys
            .checked_mul(Self::ALLIANZ_PER_KELLY)
            .map(Self)
            .ok_or(TypesError::ArithmeticOverflow)
    }

    /// Crea un monto a partir de Sudakas (1 Sudaka = 10^12 Allianz).
    pub fn from_sudaka(sudakas: u128) -> Result<Self, TypesError> {
        sudakas
            .checked_mul(Self::ALLIANZ_PER_KELLY * Self::KELLY_PER_SUDAKA)
            .map(Self)
            .ok_or(TypesError::ArithmeticOverflow)
    }

    /// Crea un monto a partir de tokens completos ROTS (1 ROTS = 10^18 Allianz).
    pub fn from_rots(rots: u128) -> Result<Self, TypesError> {
        rots
            .checked_mul(Self::ALLIANZ_PER_ROTS)
            .map(Self)
            .ok_or(TypesError::ArithmeticOverflow)
    }

    /// Alias compatible con from_rots.
    #[inline]
    pub fn from_tokens(tokens: u64) -> Result<Self, TypesError> {
        Self::from_rots(tokens as u128)
    }

    /// Devuelve las unidades mínimas indivisibles en Allianz.
    #[inline]
    pub const fn as_allianz(&self) -> u128 {
        self.0
    }

    /// Alias compatible con as_allianz.
    #[inline]
    pub const fn as_atomic(&self) -> u128 {
        self.0
    }

    /// Devuelve la cantidad entera en Kellys (truncada).
    #[inline]
    pub const fn as_kelly(&self) -> u128 {
        self.0 / Self::ALLIANZ_PER_KELLY
    }

    /// Devuelve la cantidad entera en Sudakas (truncada).
    #[inline]
    pub const fn as_sudaka(&self) -> u128 {
        self.0 / (Self::ALLIANZ_PER_KELLY * Self::KELLY_PER_SUDAKA)
    }

    /// Devuelve la cantidad entera en ROTS (truncada).
    #[inline]
    pub const fn as_rots(&self) -> u128 {
        self.0 / Self::ALLIANZ_PER_ROTS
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
    pub fn checked_mul(self, scalar: u128) -> Result<Self, TypesError> {
        self.0
            .checked_mul(scalar)
            .map(Self)
            .ok_or(TypesError::ArithmeticOverflow)
    }

    /// División escalar entera con verificación de división por cero.
    #[inline]
    pub fn checked_div(self, divisor: u128) -> Result<Self, TypesError> {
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
        let whole = self.0 / Self::ALLIANZ_PER_ROTS;
        let frac = self.0 % Self::ALLIANZ_PER_ROTS;
        if frac == 0 {
            write!(f, "{whole}.00")
        } else {
            let frac_str = format!("{frac:018}");
            let trimmed = frac_str.trim_end_matches('0');
            let display_frac = if trimmed.len() < 2 {
                &frac_str[..2]
            } else {
                trimmed
            };
            write!(f, "{whole}.{display_frac}")
        }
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
                if parts[0].is_empty() || !parts[0].bytes().all(|b| b.is_ascii_digit()) {
                    return Err(TypesError::InvalidAmountString);
                }
                let whole: u128 = parts[0].parse().map_err(|_| TypesError::InvalidAmountString)?;
                Self::from_rots(whole)
            }
            2 => {
                if parts[0].is_empty() || !parts[0].bytes().all(|b| b.is_ascii_digit()) {
                    return Err(TypesError::InvalidAmountString);
                }
                let whole: u128 = parts[0].parse().map_err(|_| TypesError::InvalidAmountString)?;
                let frac_str = parts[1];
                if frac_str.is_empty()
                    || frac_str.len() > 18
                    || !frac_str.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(TypesError::InvalidAmountString);
                }

                let mut padded = String::from(frac_str);
                while padded.len() < 18 {
                    padded.push('0');
                }
                let frac: u128 = padded.parse().map_err(|_| TypesError::InvalidAmountString)?;

                let whole_allianz = whole
                    .checked_mul(Self::ALLIANZ_PER_ROTS)
                    .ok_or(TypesError::ArithmeticOverflow)?;
                let total = whole_allianz
                    .checked_add(frac)
                    .ok_or(TypesError::ArithmeticOverflow)?;

                Ok(Self(total))
            }
            _ => Err(TypesError::InvalidAmountString),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_denominations_hierarchy() {
        // 1 Kelly = 1.000.000 Allianz
        let k1 = Amount::from_kelly(1).unwrap();
        assert_eq!(k1.as_allianz(), 1_000_000);
        assert_eq!(k1.as_kelly(), 1);

        // 1 Sudaka = 1.000.000 Kelly = 10^12 Allianz
        let s1 = Amount::from_sudaka(1).unwrap();
        assert_eq!(s1.as_allianz(), 1_000_000_000_000);
        assert_eq!(s1.as_kelly(), 1_000_000);
        assert_eq!(s1.as_sudaka(), 1);

        // 1 ROTS = 1.000.000 Sudaka = 10^18 Allianz
        let r1 = Amount::from_rots(1).unwrap();
        assert_eq!(r1.as_allianz(), 1_000_000_000_000_000_000);
        assert_eq!(r1.as_sudaka(), 1_000_000);
        assert_eq!(r1.as_kelly(), 1_000_000_000_000);
        assert_eq!(r1.as_rots(), 1);
    }

    #[test]
    fn test_total_supply_representation() {
        // 100.000.000 ROTS = 10^26 Allianz
        let max_supply = Amount::from_rots(100_000_000).unwrap();
        assert_eq!(max_supply.as_rots(), 100_000_000);
        assert_eq!(max_supply.as_allianz(), 100_000_000_000_000_000_000_000_000);
    }

    #[test]
    fn test_display_and_parse() {
        let a = Amount::from_rots(5).unwrap();
        assert_eq!(format!("{a}"), "5.00");

        let parsed: Amount = "5.00".parse().unwrap();
        assert_eq!(parsed, a);

        let parsed_frac: Amount = "87.740321".parse().unwrap();
        assert_eq!(format!("{parsed_frac}"), "87.740321");
    }
}
