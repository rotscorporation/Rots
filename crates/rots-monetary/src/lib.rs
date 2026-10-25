//! Crate rots-monetary: Reglas matemáticas de emisión (2026-2050), límite de 100M y recompensas de bloque.

pub mod constants;
pub mod curve;
pub mod error;
pub mod month_schedule;
pub mod recycling;
pub mod reward;

pub use constants::{
    ATOMIC_UNITS_PER_TOKEN, BLOCKS_PER_DAY, BLOCK_TIME_SECS, DECIMALS, END_MONTH,
    MAX_SUPPLY_ATOMIC, MAX_SUPPLY_TOKENS, MID_MONTH, START_MONTH, TOTAL_BLOCKS_CANONICAL,
    TOTAL_DAYS, TOTAL_MONTHS,
};
pub use curve::MonetaryCurve;
pub use error::MonetaryError;
pub use month_schedule::{MonthEmissionRecord, MonthSchedule};
pub use recycling::RecycledSupplyPool;
pub use reward::BlockRewardCalculator;
