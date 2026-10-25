//! Implementación matemática pura y determinista de la curva de emisión de ROTS.
//!
//! Fórmula canónica de oferta acumulada S(t):
//! S(t) = S_max * sqrt(1 - (1 - t/T)^2)
//!      = (S_max * sqrt(t * (2*T - t))) / T
//!
//! Propiedades:
//! - t = 0   => S(0)   = 0 tokens (pendiente vertical / impulso inicial de emisión)
//! - t = 145 => S(145) = 100M * sqrt(0.75) ≈ 86.602.540 tokens (86.6%)
//! - t = 290 => S(290) = 100M tokens (100%, tangente horizontal suave)
//! - t > 290 => S(t)   = 100M tokens (crecimiento cesado, subsidio = 0)

use rots_types::{Amount, BlockHeight, Month, U256};

use crate::constants::{
    MAX_SUPPLY_ATOMIC, MAX_SUPPLY_TOKENS, TOTAL_MONTHS,
};
use crate::error::MonetaryError;

/// Motor de evaluación matemática de la curva de emisión.
pub struct MonetaryCurve;

impl MonetaryCurve {
    /// Evalúa la oferta acumulada exacta para un mes dado t ∈ [0, 290].
    /// Retorna el Amount exacto en unidades atómicas (1 token = 10^8 unidades).
    pub fn cumulative_supply_at_month(month: Month) -> Amount {
        let t = month.as_u32() as u128;
        let total_t = TOTAL_MONTHS as u128;

        if t == 0 {
            return Amount::ZERO;
        }

        if t >= total_t {
            return Amount::from_atomic(MAX_SUPPLY_ATOMIC);
        }

        // t * (2*T - t)
        let two_t = 2 * total_t;
        let factor = t * (two_t - t);

        // Multiplicamos por S_max^2 para calcular la raíz con precisión completa en u128
        // S_max = 10^16 => S_max^2 = 10^32
        // Para t=145, factor = 145 * 435 = 63075
        // factor * 10^32 = 6.3075 * 10^36 < u128::MAX (3.4 * 10^38), no desborda.
        let s_max = MAX_SUPPLY_ATOMIC as u128;
        let s_max_squared = s_max * s_max;

        let radicand = factor * s_max_squared;
        let sqrt_val = radicand.isqrt();

        let atomic_result = sqrt_val / total_t;

        // Garantizar el límite incondicional de 100M tokens
        let clamped = (atomic_result as u64).min(MAX_SUPPLY_ATOMIC);
        Amount::from_atomic(clamped)
    }

    /// Evalúa la oferta acumulada para una altura de bloque específica h ∈ [0, H_max].
    /// Usa aritmética U256 para prevenir cualquier desbordamiento para millones de bloques.
    pub fn cumulative_supply_at_height(
        height: BlockHeight,
        total_blocks: BlockHeight,
    ) -> Result<Amount, MonetaryError> {
        let h = height.as_u64();
        let total_h = total_blocks.as_u64();

        if total_h == 0 {
            return Err(MonetaryError::InvalidBlockParameters);
        }

        if h == 0 {
            return Ok(Amount::ZERO);
        }

        if h >= total_h {
            return Ok(Amount::from_atomic(MAX_SUPPLY_ATOMIC));
        }

        // factor = h * (2*H - h)
        let two_h = (total_h as u128) * 2;
        let factor = (h as u128) * (two_h - (h as u128));

        // radicand = factor * S_max^2 en U256
        let s_max = MAX_SUPPLY_ATOMIC as u128;
        let s_max_sq = s_max * s_max;

        let radicand = U256::from_mul_u128(factor, s_max_sq);
        let sqrt_val = radicand.isqrt();

        let total_h_u128 = total_h as u128;
        let atomic_result = sqrt_val / total_h_u128;

        let clamped = (atomic_result as u64).min(MAX_SUPPLY_ATOMIC);
        Ok(Amount::from_atomic(clamped))
    }

    /// Retorna el límite absoluto de suministro en tokens completos (100.000.000).
    pub const fn max_supply_tokens() -> u64 {
        MAX_SUPPLY_TOKENS
    }

    /// Retorna el límite absoluto en unidades atómicas (10^16).
    pub const fn max_supply_atomic() -> u64 {
        MAX_SUPPLY_ATOMIC
    }
}
