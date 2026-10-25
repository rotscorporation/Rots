//! Manejador del comando CLI para inspección de la curva de emisión 2026-2050.

use rots_monetary::{MonetaryCurve, MonthSchedule, MAX_SUPPLY_TOKENS, MID_MONTH, TOTAL_MONTHS};
use rots_types::Month;

pub struct CurveCmd;

impl CurveCmd {
    pub fn execute() {
        println!("[Rots] Curva Monetaria Determinista (2026 - 2050)");
        println!("--------------------------------------------------------------------------------");
        println!("Fórmula Canónica de Suministro: S(t) = 100.000.000 * sqrt(1 - (1 - t/290)^2)");
        println!("Límite Inmutable Absoluto: {} ROTS (10^26 Allianz)", MAX_SUPPLY_TOKENS);
        println!("Jerarquía: 1 ROTS = 1.000.000 Sudaka | 1 Sudaka = 1.000.000 Kelly | 1 Kelly = 1.000.000 Allianz");
        println!("Regla Financiera: CERO LOOK-AHEAD BIAS (Aritmética entera pura de 128/256 bits)");
        println!("--------------------------------------------------------------------------------");

        let m0 = Month::new(0).unwrap();
        let rec0 = MonthSchedule::get_record(m0);
        println!(
            "[Hito Inicial - Octubre 2026]  Mes {:>3} => Suministro: {:>14} tokens ({:>6.2}%)",
            m0.as_u32(),
            rec0.cumulative_supply,
            (rec0.percentage_basis_points as f64) / 100.0
        );

        let m145 = Month::new(MID_MONTH).unwrap();
        let rec145 = MonthSchedule::get_record(m145);
        println!(
            "[Mitad Periodo - Dic 2038]    Mes {:>3} => Suministro: {:>14} tokens ({:>6.2}%)",
            m145.as_u32(),
            rec145.cumulative_supply,
            (rec145.percentage_basis_points as f64) / 100.0
        );

        let m290 = Month::new(TOTAL_MONTHS).unwrap();
        let rec290 = MonthSchedule::get_record(m290);
        println!(
            "[Hito Final - Diciembre 2050] Mes {:>3} => Suministro: {:>14} tokens ({:>6.2}%)",
            m290.as_u32(),
            rec290.cumulative_supply,
            (rec290.percentage_basis_points as f64) / 100.0
        );

        println!("--------------------------------------------------------------------------------");
        let post = Month::new_saturating(300);
        let s_post = MonetaryCurve::cumulative_supply_at_month(post);
        println!("[Post-2050 (Mes 300+)]        Mes 300 => Suministro: {:>14} tokens (Subsidio = 0)", s_post);
        println!("--------------------------------------------------------------------------------");
    }
}
