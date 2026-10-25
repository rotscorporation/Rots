//! Identificador de una salida no gastada específica (TxId + Índice).

use core::fmt;
use rots_crypto_hash::Hash512;

/// Identificador unívoco de una salida específica en el grafo UTXO.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct OutPoint {
    /// Hash512 de la transacción de origen.
    pub tx_id: Hash512,
    /// Índice de la salida dentro del vector de salidas de la transacción.
    pub index: u32,
}

impl OutPoint {
    /// Crea un nuevo OutPoint para una transacción y un índice dados.
    pub const fn new(tx_id: Hash512, index: u32) -> Self {
        Self { tx_id, index }
    }

    /// Retorna el OutPoint nulo canónico utilizado exclusivamente por transacciones Coinbase.
    pub const fn null() -> Self {
        Self {
            tx_id: Hash512::ZERO,
            index: u32::MAX,
        }
    }

    /// Comprueba si este outpoint representa una entrada Coinbase.
    pub fn is_null(&self) -> bool {
        self.tx_id.is_zero() && self.index == u32::MAX
    }
}

impl fmt::Display for OutPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.tx_id, self.index)
    }
}

impl fmt::Debug for OutPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OutPoint({}:{})", self.tx_id, self.index)
    }
}
