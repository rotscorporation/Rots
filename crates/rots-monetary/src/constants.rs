//! Parámetros monetarios canónicos e inmutables del protocolo ROTS.
//!
//! Jerarquía de denominaciones oficial:
//! • 1 Kelly   = 1.000.000 Allianz (10^6 Allianz)
//! • 1 Sudaka  = 1.000.000 Kelly   = 1.000.000.000.000 Allianz (10^12 Allianz)
//! • 1 ROTS    = 1.000.000 Sudaka  = 1.000.000.000.000.000.000 Allianz (10^18 Allianz)

/// Duración total del ciclo de emisión en meses (Octubre 2026 a Diciembre 2050).
pub const TOTAL_MONTHS: u32 = 290;

/// Mes de inicio (Octubre 2026).
pub const START_MONTH: u32 = 0;

/// Mes medio (Diciembre 2038 / Enero 2039).
pub const MID_MONTH: u32 = 145;

/// Mes de finalización (Diciembre 2050).
pub const END_MONTH: u32 = 290;

/// Límite estricto e inmutable de emisión total en tokens completos (100 millones de ROTS).
pub const MAX_SUPPLY_TOKENS: u64 = 100_000_000;

/// Duración total del ciclo de emisión en días (290 meses * 30 días = 8.700 días).
pub const TOTAL_DAYS: u32 = 8_700;

/// Cadencia temporal por bloque en segundos (4 segundos canónico).
pub const BLOCK_TIME_SECS: u64 = 4;

/// Bloques generados por cada día completo de 24 horas (86.400s / 4s = 21.600 bloques/día).
pub const BLOCKS_PER_DAY: u64 = 21_600;

/// Total canónico de bloques durante todo el ciclo (8.700 días * 21.600 bloques = 187.920.000 bloques).
pub const TOTAL_BLOCKS_CANONICAL: u64 = 187_920_000;

/// Decimales de precisión del protocolo (18 decimales: 1 ROTS = 10^18 Allianz).
pub const DECIMALS: u32 = 18;

/// 1 Kelly = 1.000.000 Allianz (10^6).
pub const ALLIANZ_PER_KELLY: u128 = 1_000_000;

/// 1 Sudaka = 1.000.000 Kelly (10^12 Allianz).
pub const KELLY_PER_SUDAKA: u128 = 1_000_000;

/// 1 ROTS = 1.000.000 Sudaka (10^18 Allianz).
pub const SUDAKA_PER_ROTS: u128 = 1_000_000;

/// Unidades Allianz por cada token ROTS completo (10^18).
pub const ALLIANZ_PER_ROTS: u128 = 1_000_000_000_000_000_000;

/// Alias canónico para la unidad mínima indivisible.
pub const ATOMIC_UNITS_PER_TOKEN: u128 = ALLIANZ_PER_ROTS;

/// Oferta máxima absoluta en unidades Allianz: 100.000.000 * 10^18 = 10^26 Allianz.
pub const MAX_SUPPLY_ALLIANZ: u128 = 100_000_000 * 1_000_000_000_000_000_000;

/// Alias compatible con MAX_SUPPLY_ALLIANZ.
pub const MAX_SUPPLY_ATOMIC: u128 = MAX_SUPPLY_ALLIANZ;
