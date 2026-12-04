use rots_monetary::{
    BlockRewardCalculator, MonetaryCurve, MonthSchedule, ATOMIC_UNITS_PER_TOKEN,
    MAX_SUPPLY_ATOMIC, MAX_SUPPLY_TOKENS, MID_MONTH, TOTAL_MONTHS,
};
use rots_types::{Amount, BlockHeight, Month};

#[test]
fn test_key_point_start_t0() {
    // Inicio (t = 0 — Octubre 2026): S(0) = 0 tokens
    let m0 = Month::new(0).unwrap();
    let supply_0 = MonetaryCurve::cumulative_supply_at_month(m0);
    assert_eq!(supply_0, Amount::ZERO, "En t=0 el suministro acumulado debe ser exactamente 0");
    assert_eq!(supply_0.as_atomic(), 0);
}

#[test]
fn test_key_point_mid_t145() {
    // Mitad del periodo (t = 145 meses — Diciembre 2038 / Enero 2039):
    // S(145) = 100.000.000 * sqrt(0.75) ≈ 86.602.540 tokens (86.6%)
    let m145 = Month::new(MID_MONTH).unwrap();
    let supply_145 = MonetaryCurve::cumulative_supply_at_month(m145);

    let tokens = supply_145.as_atomic() / ATOMIC_UNITS_PER_TOKEN;
    assert_eq!(
        tokens, 86_602_540,
        "En t=145 meses, el suministro debe ser exactamente 86.602.540 tokens completos"
    );

    let record = MonthSchedule::get_record(m145);
    // 8660 basis points = 86.60%
    assert_eq!(record.percentage_basis_points, 8660);
}

#[test]
fn test_key_point_end_t290() {
    // Final (t = 290 meses — Diciembre 2050):
    // S(290) = 100.000.000 tokens (100%)
    let m290 = Month::new(TOTAL_MONTHS).unwrap();
    let supply_290 = MonetaryCurve::cumulative_supply_at_month(m290);

    assert_eq!(
        supply_290.as_atomic(),
        MAX_SUPPLY_ATOMIC,
        "En t=290 meses, el suministro debe alcanzar exactamente 10^16 unidades atómicas (100M tokens)"
    );

    let tokens = supply_290.as_atomic() / ATOMIC_UNITS_PER_TOKEN;
    assert_eq!(tokens, MAX_SUPPLY_TOKENS as u128);

    let record = MonthSchedule::get_record(m290);
    assert_eq!(record.percentage_basis_points, 10_000); // 100.00%
}

#[test]
fn test_post_290_emissions_cease() {
    // Más allá del mes 290, el suministro se mantiene congelado en 100M
    let m_after = Month::new_saturating(300);
    let supply_after = MonetaryCurve::cumulative_supply_at_month(m_after);
    assert_eq!(supply_after.as_atomic(), MAX_SUPPLY_ATOMIC);
}

#[test]
fn test_strict_monotonicity_and_sum_conservation() {
    let mut previous_supply = Amount::ZERO;
    let mut accumulated_emissions = 0u128;

    for m in 1..=TOTAL_MONTHS {
        let month = Month::new(m).unwrap();
        let current_supply = MonetaryCurve::cumulative_supply_at_month(month);

        assert!(
            current_supply >= previous_supply,
            "Violación de monotonía en mes {m}: anterior {previous_supply} > actual {current_supply}"
        );

        let emission = BlockRewardCalculator::month_emission(month).unwrap();
        assert_eq!(
            current_supply.as_atomic() - previous_supply.as_atomic(),
            emission.as_atomic(),
            "La emisión del mes {m} debe ser exactamente la diferencia de oferta acumulada"
        );

        accumulated_emissions += emission.as_atomic();
        previous_supply = current_supply;
    }

    assert_eq!(
        accumulated_emissions, MAX_SUPPLY_ATOMIC,
        "La suma exacta de todas las emisiones mensuales debe ser 10^16 unidades atómicas (100M tokens)"
    );
    assert_eq!(previous_supply.as_atomic(), MAX_SUPPLY_ATOMIC);
}

#[test]
fn test_block_height_emissions() {
    // Prueba de la curva evaluada por altura de bloque con distribución diaria canónica (187.920.000 bloques a 4s/bloque)
    let total_blocks = BlockHeight::new(187_920_000);

    let s0 = MonetaryCurve::cumulative_supply_at_height(BlockHeight::new(0), total_blocks).unwrap();
    assert_eq!(s0, Amount::ZERO);

    // Mitad del periodo: Día 4.350 => Altura 4.350 * 21.600 = 93.960.000 bloques
    let mid_height = BlockHeight::new(4_350 * 21_600);
    let s_mid = MonetaryCurve::cumulative_supply_at_height(mid_height, total_blocks).unwrap();
    let mid_tokens = s_mid.as_atomic() / ATOMIC_UNITS_PER_TOKEN;
    assert_eq!(mid_tokens, 86_602_540);

    // Final del periodo: Día 8.700 => Altura 187.920.000 bloques
    let s_end = MonetaryCurve::cumulative_supply_at_height(total_blocks, total_blocks).unwrap();
    assert_eq!(s_end.as_atomic(), MAX_SUPPLY_ATOMIC);

    // Recompensa para bloque más allá del final
    let r_after = BlockRewardCalculator::block_reward(
        BlockHeight::new(187_920_001),
        total_blocks,
    )
    .unwrap();
    assert_eq!(r_after, Amount::ZERO);
}

#[test]
fn test_non_canonical_total_blocks_is_smooth_and_monotone() {
    let total = BlockHeight::new(1_000);
    let mut prev = Amount::ZERO;
    let mut sum = 0u128;
    for h in 1..=1_000 {
        let s = MonetaryCurve::cumulative_supply_at_height(BlockHeight::new(h), total).unwrap();
        assert!(s >= prev);
        let r = BlockRewardCalculator::block_reward(BlockHeight::new(h), total).unwrap();
        assert_eq!(s.as_atomic() - prev.as_atomic(), r.as_atomic());
        // El último bloque no debe saltar con un pico discontinuo
        if h == 1_000 {
            assert!(
                r.as_atomic() < MAX_SUPPLY_ATOMIC / 100,
                "El último bloque no debe tener una discontinuidad abrupta"
            );
        }
        sum += r.as_atomic();
        prev = s;
    }
    assert_eq!(sum, MAX_SUPPLY_ATOMIC);
}
