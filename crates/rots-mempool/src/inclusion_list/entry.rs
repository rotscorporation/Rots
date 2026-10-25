//! Estructura de Lista de Inclusión Forzada (crList) para resistencia a la censura.

use rots_crypto_hash::Hash512;
use rots_tx::Transaction;

/// Lista de inclusión obligatoria publicada por los validadores para erradicar la censura del líder.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct InclusionList {
    /// Transacciones obligatorias que deben ser procesadas si el bloque tiene capacidad disponible.
    pub required_transactions: Vec<Transaction>,
}

impl InclusionList {
    /// Crea una nueva lista de inclusión a partir de un conjunto de transacciones.
    pub fn new(required_transactions: Vec<Transaction>) -> Self {
        Self {
            required_transactions,
        }
    }

    /// Número de transacciones requeridas en la lista.
    #[inline]
    pub fn len(&self) -> usize {
        self.required_transactions.len()
    }

    /// Comprueba si la lista está vacía.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.required_transactions.is_empty()
    }

    /// Obtiene un vector con los identificadores TxId de todas las transacciones requeridas.
    pub fn tx_ids(&self) -> Vec<Hash512> {
        self.required_transactions.iter().map(|tx| tx.tx_id()).collect()
    }
}
