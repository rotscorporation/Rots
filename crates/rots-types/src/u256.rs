//! Entero sin signo de 256 bits determinista para aritmética de consenso.

use core::cmp::Ordering;
use core::fmt;

use crate::error::TypesError;

/// Entero de 256 bits compuesto por dos partes de 128 bits (low, high).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256 {
    pub low: u128,
    pub high: u128,
}

impl U256 {
    pub const ZERO: Self = Self { low: 0, high: 0 };
    pub const ONE: Self = Self { low: 1, high: 0 };
    pub const MAX: Self = Self { low: u128::MAX, high: u128::MAX };

    /// Crea un U256 a partir de un valor u128.
    #[inline]
    pub const fn from_u128(val: u128) -> Self {
        Self { low: val, high: 0 }
    }

    /// Crea un U256 a partir de un valor u64.
    #[inline]
    pub const fn from_u64(val: u64) -> Self {
        Self { low: val as u128, high: 0 }
    }

    /// Intenta convertir este U256 a u128, fallando si la parte alta no es cero.
    #[inline]
    pub fn try_to_u128(&self) -> Result<u128, TypesError> {
        if self.high != 0 {
            Err(TypesError::ArithmeticOverflow)
        } else {
            Ok(self.low)
        }
    }

    /// Intenta convertir este U256 a u64, fallando si excede u64::MAX.
    #[inline]
    pub fn try_to_u64(&self) -> Result<u64, TypesError> {
        if self.high != 0 || self.low > (u64::MAX as u128) {
            Err(TypesError::ArithmeticOverflow)
        } else {
            Ok(self.low as u64)
        }
    }

    /// Suma con verificación de desbordamiento.
    pub fn checked_add(self, other: Self) -> Result<Self, TypesError> {
        let (low, carry) = self.low.overflowing_add(other.low);
        let carry_val = if carry { 1u128 } else { 0u128 };
        let (high_tmp, carry_high1) = self.high.overflowing_add(other.high);
        let (high, carry_high2) = high_tmp.overflowing_add(carry_val);
        if carry_high1 || carry_high2 {
            Err(TypesError::ArithmeticOverflow)
        } else {
            Ok(Self { low, high })
        }
    }

    /// Resta con verificación de subdesbordamiento.
    pub fn checked_sub(self, other: Self) -> Result<Self, TypesError> {
        if self < other {
            return Err(TypesError::ArithmeticUnderflow);
        }
        let (low, borrow) = self.low.overflowing_sub(other.low);
        let borrow_val = if borrow { 1u128 } else { 0u128 };
        let high = self.high - other.high - borrow_val;
        Ok(Self { low, high })
    }

    /// Multiplica un U256 por un u128 con detección rigurosa de desbordamiento.
    pub fn mul_u128(self, other: u128) -> Result<Self, TypesError> {
        if other == 0 || (self.low == 0 && self.high == 0) {
            return Ok(Self::ZERO);
        }

        // self * other = (self.high * other) * 2^128 + (self.low * other)
        // 1. Producto exacto de 256 bits para self.low * other
        let low_prod = Self::from_mul_u128(self.low, other);

        // 2. Si self.high es cero, el resultado cabe exactamente en low_prod
        if self.high == 0 {
            return Ok(low_prod);
        }

        // 3. Producto exacto de 256 bits para self.high * other
        let high_prod = Self::from_mul_u128(self.high, other);

        // Si high_prod.high != 0, entonces (self.high * other) >= 2^128, lo que al multiplicarse
        // por 2^128 supera 2^256 (desbordamiento garantizado).
        if high_prod.high != 0 {
            return Err(TypesError::ArithmeticOverflow);
        }

        // 4. Sumar el acarreo de low_prod (low_prod.high) a la parte baja de high_prod (high_prod.low)
        let high = high_prod
            .low
            .checked_add(low_prod.high)
            .ok_or(TypesError::ArithmeticOverflow)?;

        Ok(Self {
            low: low_prod.low,
            high,
        })
    }

    /// Multiplica dos valores u128 devolviendo un U256 exacto sin desbordamiento.
    pub fn from_mul_u128(a: u128, b: u128) -> Self {
        let a0 = a as u64 as u128;
        let a1 = a >> 64;
        let b0 = b as u64 as u128;
        let b1 = b >> 64;

        let p0 = a0 * b0;
        let p1 = a1 * b0;
        let p2 = a0 * b1;
        let p3 = a1 * b1;

        let p0_low = (p0 as u64) as u128;
        let p0_high = p0 >> 64;
        let p1_low = (p1 as u64) as u128;
        let p1_high = p1 >> 64;
        let p2_low = (p2 as u64) as u128;
        let p2_high = p2 >> 64;

        let mid64 = p0_high + p1_low + p2_low;
        let mid64_low = ((mid64 as u64) as u128) << 64;
        let mid64_high = mid64 >> 64;

        let low = p0_low | mid64_low;
        let high = p3 + p1_high + p2_high + mid64_high;

        Self { low, high }
    }

    /// División entera entre este U256 y un divisor u128.
    pub fn div_u128(self, divisor: u128) -> Result<Self, TypesError> {
        if divisor == 0 {
            return Err(TypesError::DivisionByZero);
        }
        if self.high == 0 {
            return Ok(Self {
                low: self.low / divisor,
                high: 0,
            });
        }

        let mut rem: u128 = 0;
        let mut high: u128 = 0;
        let mut low: u128 = 0;

        for i in (0..128).rev() {
            let next_bit = ((self.high >> i) & 1) as u8;
            let rem_carry = (rem >> 127) as u8;
            rem = (rem << 1) | (next_bit as u128);

            if rem_carry > 0 || rem >= divisor {
                rem = rem.wrapping_sub(divisor);
                high |= 1 << i;
            }
        }

        for i in (0..128).rev() {
            let next_bit = ((self.low >> i) & 1) as u8;
            let rem_carry = (rem >> 127) as u8;
            rem = (rem << 1) | (next_bit as u128);

            if rem_carry > 0 || rem >= divisor {
                rem = rem.wrapping_sub(divisor);
                low |= 1 << i;
            }
        }

        Ok(Self { low, high })
    }

    /// Calcula la raíz cuadrada entera exacta floor(sqrt(n)) en tiempo determinista.
    pub fn isqrt(self) -> u128 {
        if self.high == 0 {
            return self.low.isqrt();
        }

        let mut left: u128 = 1;
        let mut right: u128 = u128::MAX;
        let mut ans: u128 = 0;

        while left <= right {
            let mid = left + (right - left) / 2;
            let mid_sq = Self::from_mul_u128(mid, mid);

            if mid_sq <= self {
                ans = mid;
                if mid == u128::MAX {
                    break;
                }
                left = mid + 1;
            } else {
                if mid == 0 {
                    break;
                }
                right = mid - 1;
            }
        }

        ans
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.high.cmp(&other.high) {
            Ordering::Equal => self.low.cmp(&other.low),
            ord => ord,
        }
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.high == 0 {
            write!(f, "{}", self.low)
        } else {
            write!(f, "U256(0x{:032x}_{:032x})", self.high, self.low)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_div_u128_large_divisor_no_overflow() {
        let large_divisor = (1u128 << 127) + 12345;
        let val = U256 {
            high: 5,
            low: 99999999,
        };
        let res = val.div_u128(large_divisor).expect("División debe ser exitosa");
        assert_eq!(res.high, 0);

        // Prueba con divisor u128::MAX sobre 2^128 (high: 1, low: 0)
        let max_div = u128::MAX;
        let val2 = U256 {
            high: 1,
            low: 0,
        };
        let res2 = val2.div_u128(max_div).expect("División con u128::MAX");
        assert_eq!(res2, U256::ONE);

        // División entre 0
        assert!(matches!(val.div_u128(0), Err(TypesError::DivisionByZero)));
    }

    #[test]
    fn test_from_mul_u128_max() {
        // (2^128 - 1) * (2^128 - 1) = 2^256 - 2^129 + 1 = (2^128 - 2) * 2^128 + 1
        let res = U256::from_mul_u128(u128::MAX, u128::MAX);
        assert_eq!(res.low, 1);
        assert_eq!(res.high, u128::MAX - 1);
    }

    #[test]
    fn test_mul_u128_comprehensive_overflow_detection() {
        // 1. Casos neutros y ceros
        assert_eq!(U256::ZERO.mul_u128(12345).unwrap(), U256::ZERO);
        assert_eq!(U256::ONE.mul_u128(0).unwrap(), U256::ZERO);
        assert_eq!(U256::ONE.mul_u128(1).unwrap(), U256::ONE);

        // 2. Multiplicación dentro de u128
        let val = U256::from_u128(1_000_000);
        let res = val.mul_u128(500).unwrap();
        assert_eq!(res, U256::from_u128(500_000_000));

        // 3. Multiplicación cruzando la frontera de 128 bits sin desbordar 256 bits
        let max_u128 = U256::from_u128(u128::MAX);
        let res_max = max_u128.mul_u128(u128::MAX).unwrap();
        assert_eq!(res_max.low, 1);
        assert_eq!(res_max.high, u128::MAX - 1);

        // 4. Escalado en high sin desbordar
        let val_high = U256 { high: 10, low: 20 };
        let res_high = val_high.mul_u128(5).unwrap();
        assert_eq!(res_high.high, 50);
        assert_eq!(res_high.low, 100);

        // 5. Desbordamiento directo en self.high * other (high_prod.high != 0)
        let val_overflow_1 = U256 { high: u128::MAX, low: 0 };
        assert!(matches!(
            val_overflow_1.mul_u128(2),
            Err(TypesError::ArithmeticOverflow)
        ));

        // 6. Desbordamiento sutil: high_prod.high == 0 pero la suma de acarreos high_term.low + low_term.high supera 2^128
        // self = 1 * 2^128 + u128::MAX, other = u128::MAX
        // (2^129 - 1) * (2^128 - 1) = 2^257 - 2^129 - 2^128 + 1 > 2^256
        let val_overflow_carry = U256 { high: 1, low: u128::MAX };
        assert!(matches!(
            val_overflow_carry.mul_u128(u128::MAX),
            Err(TypesError::ArithmeticOverflow)
        ));

        // 7. Prueba determinista exhaustiva (10.000 iteraciones con generador LCG determinista)
        let mut state: u64 = 0xdeadbeefcafebabe;
        let mut next_u128 = || -> u128 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let h = state as u128;
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let l = state as u128;
            (h << 64) | l
        };

        for _ in 0..10_000 {
            let sl = next_u128();
            let sh = next_u128();
            let ot = next_u128();

            let u = U256 { low: sl, high: sh };
            let res = u.mul_u128(ot);

            // Validar contra la computación canónica
            let low_term = U256::from_mul_u128(sl, ot);
            let expected_overflow = if sh == 0 {
                false
            } else {
                let high_term = U256::from_mul_u128(sh, ot);
                high_term.high != 0 || high_term.low.checked_add(low_term.high).is_none()
            };

            if expected_overflow {
                assert_eq!(res, Err(TypesError::ArithmeticOverflow));
            } else {
                assert!(res.is_ok());
            }
        }
    }
}
