//! Módulo de funciones de derivación de claves protegidas contra GPU/ASIC.

pub mod argon;

pub use argon::{
    ArgonKdf, DEFAULT_ARGON_M_COST, DEFAULT_ARGON_P_COST, DEFAULT_ARGON_T_COST, KDF_OUTPUT_SIZE,
    KDF_SALT_SIZE, MAX_ARGON_M_COST, MAX_ARGON_T_COST, MIN_ARGON_M_COST,
};
