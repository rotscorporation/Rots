//! Entrada UTXO almacenada en el conjunto de salidas no gastadas.

use rots_tx::TxOutput;
use rots_types::BlockHeight;

/// Registro de una salida no gastada viva en el estado global.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UtxoEntry {
    /// Salida de transacción correspondiente.
    pub output: TxOutput,
    /// Altura de bloque en la que fue minada/confirmada esta salida.
    pub block_height: BlockHeight,
    /// Indica si esta salida proviene de una transacción Coinbase.
    pub is_coinbase: bool,
}

impl UtxoEntry {
    /// Regla estándar de madurez para salidas Coinbase (100 bloques).
    pub const COINBASE_MATURITY: u64 = 100;

    /// Crea una nueva entrada UTXO regular.
    pub fn new_regular(output: TxOutput, block_height: BlockHeight) -> Self {
        Self {
            output,
            block_height,
            is_coinbase: false,
        }
    }

    /// Crea una nueva entrada UTXO proveniente de Coinbase.
    pub fn new_coinbase(output: TxOutput, block_height: BlockHeight) -> Self {
        Self {
            output,
            block_height,
            is_coinbase: true,
        }
    }

    /// Comprueba si la salida es madura para ser gastada a la altura actual.
    pub fn is_mature(&self, current_height: BlockHeight) -> bool {
        if !self.is_coinbase {
            return true;
        }
        current_height
            .as_u64()
            .saturating_sub(self.block_height.as_u64())
            >= Self::COINBASE_MATURITY
    }
}
