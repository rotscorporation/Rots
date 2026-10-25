//! Estructura de Bloque completo (Cabecera + Transacciones).

use rots_crypto_hash::{Hash512, MerkleTree512};
use rots_tx::Transaction;

use crate::error::ConsensusTypeError;
use crate::header::BlockHeader;

/// Bloque de transacciones propuesto o finalizado en el consenso BFT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// Cabecera del bloque.
    pub header: BlockHeader,
    /// Vector de transacciones (la primera debe ser siempre Coinbase).
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Construye un nuevo bloque validando que la raíz de Merkle coincida con las transacciones.
    pub fn new(header: BlockHeader, transactions: Vec<Transaction>) -> Result<Self, ConsensusTypeError> {
        if transactions.is_empty() {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "El bloque debe contener al menos la transacción Coinbase".into(),
            ));
        }

        if !transactions[0].is_coinbase() {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "La primera transacción del bloque debe ser de tipo Coinbase".into(),
            ));
        }

        // Verificamos que la raíz de Merkle calculada coincida con la de la cabecera
        let tx_ids: Vec<Hash512> = transactions.iter().map(|tx| tx.tx_id()).collect();
        let tree = MerkleTree512::from_leaves(&tx_ids)
            .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))?;

        if tree.root() != header.tx_merkle_root {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "La raíz de Merkle de las transacciones no coincide con la cabecera".into(),
            ));
        }

        Ok(Self {
            header,
            transactions,
        })
    }

    /// Retorna el hash canónico del bloque.
    #[inline]
    pub fn block_hash(&self) -> Hash512 {
        self.header.block_hash()
    }

    /// Retorna la transacción Coinbase del bloque.
    #[inline]
    pub fn coinbase(&self) -> &Transaction {
        &self.transactions[0]
    }

    /// Retorna las transacciones regulares (excluyendo la Coinbase inicial).
    #[inline]
    pub fn regular_transactions(&self) -> &[Transaction] {
        &self.transactions[1..]
    }
}
