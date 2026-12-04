//! Configuración y límites de capacidad de la Mempool.

/// Tiempo de expiración por defecto para transacciones en mempool (24 horas).
pub const DEFAULT_TX_TTL_SECONDS: u64 = 86_400;

/// Límite máximo canónico de peso de bloque por defecto (4 MB para 140 TPS a 4s por bloque).
pub const DEFAULT_MAX_BLOCK_WEIGHT_BYTES: usize = 4 * 1024 * 1024;

/// Objetivo de peso dinámico de bloque para evitar saturación de memoria y congestión (3 MB).
pub const DEFAULT_TARGET_BLOCK_WEIGHT_BYTES: usize = 3 * 1024 * 1024;

/// Parámetros configurables de la mempool de transacciones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MempoolConfig {
    /// Número máximo de transacciones admitidas simultáneamente.
    pub max_transactions: usize,
    /// Límite total de bytes admitidos en memoria.
    pub max_memory_bytes: usize,
    /// Tasa mínima de comisión requerida (unidades Allianz por byte).
    pub min_fee_rate_per_byte: u128,
    /// Tamaño máximo en bytes de las transacciones seleccionadas para un bloque.
    pub max_block_weight_bytes: usize,
    /// Tiempo de vida máximo de una transacción en la mempool antes de expirar (en segundos).
    pub tx_ttl_seconds: u64,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            max_transactions: 50_000,
            max_memory_bytes: 128 * 1024 * 1024, // 128 MB (suficiente para txs confidenciales STARK de ~424 KB - 1.2 MB)
            min_fee_rate_per_byte: 1,            // 1 Allianz / byte
            max_block_weight_bytes: DEFAULT_MAX_BLOCK_WEIGHT_BYTES, // 4 MB por bloque
            tx_ttl_seconds: DEFAULT_TX_TTL_SECONDS,                 // 86_400 s (24 horas)
        }
    }
}
