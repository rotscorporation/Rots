//! Parámetros monetarios canónicos e inmutables del protocolo ROTS.

/// Duración total del ciclo de emisión en meses (Octubre 2026 a Diciembre 2050).
pub const TOTAL_MONTHS: u32 = 290;

/// Mes de inicio (Octubre 2026).
pub const START_MONTH: u32 = 0;

/// Mes medio (Diciembre 2038 / Enero 2039).
pub const MID_MONTH: u32 = 145;

/// Mes de finalización (Diciembre 2050).
pub const END_MONTH: u32 = 290;

/// Límite estricto e inmutable de emisión total en tokens completos (100 millones).
pub const MAX_SUPPLY_TOKENS: u64 = 100_000_000;

/// Decimales de precisión del protocolo (estándar tipo Satoshi, 8 decimales).
pub const DECIMALS: u32 = 8;

/// Unidades atómicas por cada token completo (10^8).
pub const ATOMIC_UNITS_PER_TOKEN: u64 = 100_000_000;

/// Oferta máxima absoluta en unidades atómicas: 100.000.000 * 10^8 = 10^16.
pub const MAX_SUPPLY_ATOMIC: u64 = 10_000_000_000_000_000;
