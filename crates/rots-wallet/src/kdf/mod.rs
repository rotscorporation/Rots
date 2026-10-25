//! Módulo de funciones de derivación de claves protegidas contra GPU/ASIC.

pub mod argon;

pub use argon::{ArgonKdf, KDF_OUTPUT_SIZE, KDF_SALT_SIZE};
