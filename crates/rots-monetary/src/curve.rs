//! Implementación matemática pura y determinista de la curva de emisión de ROTS.
//!
//! Fórmula canónica de oferta acumulada S(t):
//! S(t) = S_max * sqrt(1 - (1 - t/T)^2)
//!      = (S_max * sqrt(t * (2*T - t))) / T
//!
//! Propiedades:
//! - t = 0   => S(0)   = 0 Allianz (pendiente vertical / impulso inicial de emisión)
//! - t = 145 => S(145) = 100M * sqrt(0.75) ≈ 86.602.540 tokens (86.6%)
//! - t = 290 => S(290) = 100M tokens (100%, tangente horizontal suave)
//! - t > 290 => S(t)   = 100M tokens (crecimiento cesado, subsidio = 0)

use rots_types::{Amount, BlockHeight, Month, U256};

use crate::constants::{
    BLOCKS_PER_DAY, MAX_SUPPLY_ALLIANZ, MAX_SUPPLY_ATOMIC, MAX_SUPPLY_TOKENS,
    TOTAL_BLOCKS_CANONICAL, TOTAL_DAYS, TOTAL_MONTHS,
};
use crate::error::MonetaryError;

/// Motor de evaluación matemática de la curva de emisión.
pub struct MonetaryCurve;

impl MonetaryCurve {
    /// Evalúa la oferta acumulada exacta para un día dado d ∈ [0, 8700].
    /// Retorna el Amount exacto en unidades Allianz (1 token ROTS = 10^18 Allianz).
    pub fn cumulative_supply_at_day(day: u32) -> Amount {
        let d = day as u128;
        let total_d = TOTAL_DAYS as u128;

        if d == 0 {
            return Amount::ZERO;
        }

        if d >= total_d {
            return Amount::from_allianz(MAX_SUPPLY_ALLIANZ);
        }

        let two_d = 2 * total_d;
        let factor = d * (two_d - d);

        // s_max = 10^26 Allianz => s_max^2 = 10^52 (evaluado con U256)
        let s_max_u256 = U256::from_u128(MAX_SUPPLY_ALLIANZ);
        let s_max_squared = s_max_u256.mul_u128(MAX_SUPPLY_ALLIANZ).unwrap();

        // radicand = factor * s_max_squared (en U256, sin overflow)
        let radicand = s_max_squared.mul_u128(factor).unwrap();
        let sqrt_val = radicand.isqrt();

        let allianz_result = sqrt_val / total_d;
        let clamped = allianz_result.min(MAX_SUPPLY_ALLIANZ);
        Amount::from_allianz(clamped)
    }

    /// Retorna el día de emisión al que pertenece una altura de bloque dada (1-indexado).
    /// Altura 1..=21600 => Día 1
    /// Altura 21601..=43200 => Día 2, etc.
    #[inline]
    pub fn day_for_height(height: BlockHeight) -> u32 {
        let h = height.as_u64();
        if h == 0 {
            return 0;
        }
        let day_u64 = (h - 1) / BLOCKS_PER_DAY + 1;
        u32::try_from(day_u64).unwrap_or(u32::MAX)
    }

    /// Evalúa la oferta acumulada exacta para un mes dado t ∈ [0, 290].
    /// Retorna el Amount exacto en unidades Allianz (1 token ROTS = 10^18 Allianz).
    pub fn cumulative_supply_at_month(month: Month) -> Amount {
        let t = month.as_u32() as u128;
        let total_t = TOTAL_MONTHS as u128;

        if t == 0 {
            return Amount::ZERO;
        }

        if t >= total_t {
            return Amount::from_allianz(MAX_SUPPLY_ALLIANZ);
        }

        let two_t = 2 * total_t;
        let factor = t * (two_t - t);

        let s_max_u256 = U256::from_u128(MAX_SUPPLY_ALLIANZ);
        let s_max_squared = s_max_u256.mul_u128(MAX_SUPPLY_ALLIANZ).unwrap();

        let radicand = s_max_squared.mul_u128(factor).unwrap();
        let sqrt_val = radicand.isqrt();

        let allianz_result = sqrt_val / total_t;
        let clamped = allianz_result.min(MAX_SUPPLY_ALLIANZ);
        Amount::from_allianz(clamped)
    }

    /// Evalúa la oferta acumulada exacta S(h) para una altura de bloque dada h con calibración diaria.
    pub fn cumulative_supply_at_height(
        height: BlockHeight,
        total_blocks: BlockHeight,
    ) -> Result<Amount, MonetaryError> {
        let h = height.as_u64();
        let total = total_blocks.as_u64();

        if total == 0 {
            return Err(MonetaryError::InvalidBlockParameters);
        }

        if h == 0 {
            return Ok(Amount::ZERO);
        }

        if h >= total {
            return Ok(Amount::from_allianz(MAX_SUPPLY_ALLIANZ));
        }

        // Si el horizonte `total` difiere del canónico (p. ej. testnets o redes con otra cadencia),
        // evaluamos la curva cuadrática suave exacta S(h) = S_max * sqrt(h * (2*T - h)) / T
        // evitando cualquier salto discontinuo en el bloque final.
        if total != TOTAL_BLOCKS_CANONICAL {
            let h_u128 = h as u128;
            let total_u128 = total as u128;
            let factor = h_u128
                .checked_mul(2 * total_u128 - h_u128)
                .ok_or(MonetaryError::MathOverflow)?;
            let s_max_u256 = U256::from_u128(MAX_SUPPLY_ALLIANZ);
            let s_max_squared = s_max_u256
                .mul_u128(MAX_SUPPLY_ALLIANZ)
                .map_err(|_| MonetaryError::MathOverflow)?;
            let radicand = s_max_squared
                .mul_u128(factor)
                .map_err(|_| MonetaryError::MathOverflow)?;
            let sqrt_val = radicand.isqrt();
            let allianz_result = sqrt_val / total_u128;
            return Ok(Amount::from_allianz(allianz_result.min(MAX_SUPPLY_ALLIANZ)));
        }

        let day = Self::day_for_height(height);
        if day > TOTAL_DAYS {
            return Ok(Amount::from_allianz(MAX_SUPPLY_ALLIANZ));
        }

        let s_curr_day = Self::cumulative_supply_at_day(day);
        let s_prev_day = if day > 1 {
            Self::cumulative_supply_at_day(day - 1)
        } else {
            Amount::ZERO
        };

        let day_emission = s_curr_day.as_allianz().saturating_sub(s_prev_day.as_allianz());
        let reward_per_block = day_emission / (BLOCKS_PER_DAY as u128);

        let blocks_today = ((h - 1) % BLOCKS_PER_DAY + 1) as u128;
        let accumulated = s_prev_day
            .as_allianz()
            .saturating_add(blocks_today * reward_per_block);

        let clamped = accumulated.min(MAX_SUPPLY_ALLIANZ);
        Ok(Amount::from_allianz(clamped))
    }

    /// Retorna el límite máximo canónico de emisión en tokens completos (100 millones).
    #[inline]
    pub const fn max_supply_tokens() -> u64 {
        MAX_SUPPLY_TOKENS
    }

    /// Retorna el límite máximo canónico de emisión en unidades Allianz (10^26 Allianz).
    #[inline]
    pub const fn max_supply_allianz() -> u128 {
        MAX_SUPPLY_ALLIANZ
    }

    /// Alias compatible con max_supply_allianz.
    #[inline]
    pub const fn max_supply_atomic() -> u128 {
        MAX_SUPPLY_ATOMIC
    }
}
