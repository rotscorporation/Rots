//! Cálculo de subsidios de bloque y emisiones mensuales deterministas.
//!
//! Regla estricta de finanzas: CERO LOOK-AHEAD BIAS.
//! El subsidio de un bloque h depende única y exclusivamente de la altura actual h
//! y de las constantes canónicas inmutables del protocolo.

use rots_types::{Amount, BlockHeight, Month};

use crate::constants::MAX_SUPPLY_ATOMIC;
use crate::curve::MonetaryCurve;
use crate::error::MonetaryError;

/// Calculador de recompensas y emisiones sin Look-Ahead Bias.
pub struct BlockRewardCalculator;

impl BlockRewardCalculator {
    /// Calcula el subsidio de emisión para un bloque dado h.
    /// Para h = 0 (Génesis): subsidio = 0 (Lanzamiento 100% justo sin preminado).
    /// Para 0 < h <= H_max: R(h) = S(h) - S(h-1).
    /// Para h > H_max: R(h) = 0 (La emisión ha terminado en 2050, solo comisiones).
    pub fn block_reward(
        height: BlockHeight,
        total_blocks: BlockHeight,
    ) -> Result<Amount, MonetaryError> {
        let h = height.as_u64();
        let total = total_blocks.as_u64();

        if total == 0 {
            return Err(MonetaryError::InvalidBlockParameters);
        }

        if h == 0 || h > total {
            return Ok(Amount::ZERO);
        }

        let s_current = MonetaryCurve::cumulative_supply_at_height(height, total_blocks)?;
        let prev_height = BlockHeight::new(h - 1);
        let s_prev = MonetaryCurve::cumulative_supply_at_height(prev_height, total_blocks)?;

        if s_current < s_prev {
            return Err(MonetaryError::NonMonotonicSupply {
                previous: s_prev.as_atomic(),
                current: s_current.as_atomic(),
            });
        }

        s_current
            .checked_sub(s_prev)
            .map_err(|_| MonetaryError::MathOverflow)
    }

    /// Calcula el subsidio de emisión para un bloque dado h, sumando la cuota proveniente de monedas recicladas.
    ///
    /// Mantiene el límite estricto de emisión total y asegura que el suministro converja a 100M
    /// sin enriquecer en el acto a ningún nodo y redistribuyendo la fianza confiscada a futuro.
    pub fn block_reward_with_recycling(
        height: BlockHeight,
        total_blocks: BlockHeight,
        recycled_portion: Amount,
    ) -> Result<Amount, MonetaryError> {
        let base = Self::block_reward(height, total_blocks)?;
        if height.as_u64() == 0 {
            return Ok(Amount::ZERO);
        }
        let combined = base
            .checked_add(recycled_portion)
            .map_err(|_| MonetaryError::MathOverflow)?;
        Self::validate_supply_ceiling(combined)?;
        Ok(combined)
    }

    /// Calcula la emisión neta correspondiente a un día dado d ∈ [1, 8700].
    /// E(d) = S(d) - S(d-1).
    pub fn day_emission(day: u32) -> Result<Amount, MonetaryError> {
        if day == 0 {
            return Ok(Amount::ZERO);
        }

        let s_current = MonetaryCurve::cumulative_supply_at_day(day);
        let s_prev = MonetaryCurve::cumulative_supply_at_day(day - 1);

        if s_current < s_prev {
            return Err(MonetaryError::NonMonotonicSupply {
                previous: s_prev.as_atomic(),
                current: s_current.as_atomic(),
            });
        }

        s_current
            .checked_sub(s_prev)
            .map_err(|_| MonetaryError::MathOverflow)
    }

    /// Calcula la emisión neta correspondiente a un mes dado t ∈ [1, 290].
    /// E(t) = S(t) - S(t-1).
    pub fn month_emission(month: Month) -> Result<Amount, MonetaryError> {
        let t = month.as_u32();
        if t == 0 {
            return Ok(Amount::ZERO);
        }

        let s_current = MonetaryCurve::cumulative_supply_at_month(month);
        let prev_month = Month::new_saturating(t - 1);
        let s_prev = MonetaryCurve::cumulative_supply_at_month(prev_month);

        if s_current < s_prev {
            return Err(MonetaryError::NonMonotonicSupply {
                previous: s_prev.as_atomic(),
                current: s_current.as_atomic(),
            });
        }

        s_current
            .checked_sub(s_prev)
            .map_err(|_| MonetaryError::MathOverflow)
    }

    /// Verifica que la oferta acumulada no exceda el límite máximo de 100 millones.
    pub fn validate_supply_ceiling(supply: Amount) -> Result<(), MonetaryError> {
        if supply.as_atomic() > MAX_SUPPLY_ATOMIC {
            Err(MonetaryError::SupplyCeilingExceeded {
                current: supply.as_atomic(),
                max: MAX_SUPPLY_ATOMIC,
            })
        } else {
            Ok(())
        }
    }
}
