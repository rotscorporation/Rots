//! Calendario estructurado de emisión mensual desde Octubre 2026 a Diciembre 2050.

use rots_types::{Amount, Month};

use crate::constants::{END_MONTH, MID_MONTH, START_MONTH, TOTAL_MONTHS};
use crate::curve::MonetaryCurve;
use crate::reward::BlockRewardCalculator;

/// Entrada informativa para un mes específico en el cronograma de emisión.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonthEmissionRecord {
    pub month: Month,
    pub cumulative_supply: Amount,
    pub month_emission: Amount,
    pub percentage_basis_points: u32, // 10000 = 100.00%, 8660 = 86.60%
}

/// Calendario mensual completo del protocolo.
pub struct MonthSchedule;

impl MonthSchedule {
    /// Obtiene el registro de emisión para un mes dado.
    pub fn get_record(month: Month) -> MonthEmissionRecord {
        let cumulative = MonetaryCurve::cumulative_supply_at_month(month);
        let emission = BlockRewardCalculator::month_emission(month).unwrap_or(Amount::ZERO);

        let s_max = MonetaryCurve::max_supply_atomic() as u128;
        let current = cumulative.as_atomic() as u128;
        let percentage_basis_points = ((current * 10_000) / s_max) as u32;

        MonthEmissionRecord {
            month,
            cumulative_supply: cumulative,
            month_emission: emission,
            percentage_basis_points,
        }
    }

    /// Comprueba si el mes corresponde al hito inicial (Octubre 2026).
    pub fn is_start(month: Month) -> bool {
        month.as_u32() == START_MONTH
    }

    /// Comprueba si el mes corresponde a la mitad del periodo (Diciembre 2038 / Enero 2039).
    pub fn is_midpoint(month: Month) -> bool {
        month.as_u32() == MID_MONTH
    }

    /// Comprueba si el mes corresponde al cierre del ciclo (Diciembre 2050).
    pub fn is_end(month: Month) -> bool {
        month.as_u32() == END_MONTH
    }

    /// Devuelve el total de meses del calendario (290).
    pub const fn total_months() -> u32 {
        TOTAL_MONTHS
    }
}
