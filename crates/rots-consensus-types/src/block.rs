//! Estructura de Bloque completo (Cabecera + Transacciones).

use std::collections::HashSet;
use rots_crypto_hash::{hash512_with_domain, Hash512, MerkleTree512};
use rots_tx::Transaction;

use crate::error::ConsensusTypeError;
use crate::header::BlockHeader;
use crate::vote::Vote;

/// Límite máximo canónico de peso de bloque en bytes (4 MB).
pub const MAX_BLOCK_WEIGHT_BYTES: usize = 4 * 1024 * 1024;
/// Límite máximo de evidencias de equivocación por bloque (anti-DoS).
pub const MAX_BLOCK_EQUIVOCATIONS: usize = 64;
/// Dominio para hashear evidencias de equivocación dentro de la raíz Merkle del bloque.
pub const DOMAIN_BLOCK_EQUIVOCATION_LEAF: &[u8] = b"ROTS-BFT-EQUIVOCATION-LEAF-V1";

/// Calcula el hash canónico de una pareja de votos contradictorios para incluirlo en `tx_merkle_root`.
pub fn hash_equivocation_pair(v1: &Vote, v2: &Vote) -> Hash512 {
    let (a, b) = if v1.block_hash.as_bytes() <= v2.block_hash.as_bytes() {
        (v1, v2)
    } else {
        (v2, v1)
    };
    let mut buf = Vec::with_capacity(256 + a.signature.len() + b.signature.len());
    for v in [a, b] {
        buf.extend_from_slice(v.block_hash.as_bytes());
        buf.extend_from_slice(&v.view.as_u64().to_le_bytes());
        buf.extend_from_slice(&v.height.as_u64().to_le_bytes());
        buf.extend_from_slice(v.voter.as_bytes());
        buf.extend_from_slice(&(v.signature.len() as u32).to_le_bytes());
        buf.extend_from_slice(&v.signature);
    }
    hash512_with_domain(DOMAIN_BLOCK_EQUIVOCATION_LEAF, &buf)
}

/// Bloque de transacciones propuesto o finalizado en el consenso BFT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// Cabecera del bloque.
    pub header: BlockHeader,
    /// Vector de transacciones (la primera debe ser siempre Coinbase).
    pub transactions: Vec<Transaction>,
    /// Evidencias de equivocación BFT `(vote1, vote2)` incluidas on-chain para slashing determinista.
    pub equivocations: Vec<(Vote, Vote)>,
}

impl Block {
    /// Construye un nuevo bloque validando Coinbase, unicidad de `tx_id`, peso máximo y raíz Merkle.
    pub fn new(header: BlockHeader, transactions: Vec<Transaction>) -> Result<Self, ConsensusTypeError> {
        Self::new_with_equivocations(header, transactions, Vec::new())
    }

    /// Construye un nuevo bloque incluyendo evidencias de equivocación on-chain comprometidas en `tx_merkle_root`.
    pub fn new_with_equivocations(
        header: BlockHeader,
        transactions: Vec<Transaction>,
        equivocations: Vec<(Vote, Vote)>,
    ) -> Result<Self, ConsensusTypeError> {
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

        if transactions[1..].iter().any(|tx| tx.is_coinbase()) {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "No se permiten transacciones Coinbase adicionales fuera del índice 0".into(),
            ));
        }

        if equivocations.len() > MAX_BLOCK_EQUIVOCATIONS {
            return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                "Cantidad de evidencias de equivocación ({}) excede el máximo ({MAX_BLOCK_EQUIVOCATIONS})",
                equivocations.len()
            )));
        }

        let mut seen_ids = HashSet::with_capacity(transactions.len());
        let mut leaves = Vec::with_capacity(transactions.len() + equivocations.len());
        let mut total_weight = 0usize;

        for tx in &transactions {
            let id = tx.tx_id();
            if !seen_ids.insert(id) {
                return Err(ConsensusTypeError::InvalidBlockStructure(
                    "Transacción duplicada detectada dentro del mismo bloque".into(),
                ));
            }
            total_weight = total_weight.saturating_add(tx.size_bytes());
            if total_weight > MAX_BLOCK_WEIGHT_BYTES {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "Peso total del bloque ({total_weight} B) excede MAX_BLOCK_WEIGHT_BYTES ({MAX_BLOCK_WEIGHT_BYTES} B)"
                )));
            }
            leaves.push(id);
        }

        for (v1, v2) in &equivocations {
            leaves.push(hash_equivocation_pair(v1, v2));
        }

        let tree = MerkleTree512::from_leaves(&leaves)
            .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))?;

        if tree.root() != header.tx_merkle_root {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "La raíz de Merkle de las transacciones no coincide con la cabecera".into(),
            ));
        }

        Ok(Self {
            header,
            transactions,
            equivocations,
        })
    }

    /// Retorna el hash canónico del bloque.
    #[inline]
    pub fn block_hash(&self) -> Hash512 {
        self.header.block_hash()
    }

    /// Retorna la transacción Coinbase del bloque (o `None` si el bloque fue mutado vacío).
    #[inline]
    pub fn coinbase_opt(&self) -> Option<&Transaction> {
        self.transactions.first()
    }

    /// Retorna la transacción Coinbase del bloque.
    #[inline]
    pub fn coinbase(&self) -> &Transaction {
        &self.transactions[0]
    }

    /// Retorna las transacciones regulares (excluyendo la Coinbase inicial, seguro ante vector vacío).
    #[inline]
    pub fn regular_transactions(&self) -> &[Transaction] {
        if self.transactions.len() <= 1 {
            &[]
        } else {
            &self.transactions[1..]
        }
    }

    /// Peso total en bytes de todas las transacciones del bloque (incluyendo Coinbase).
    pub fn total_tx_weight_bytes(&self) -> usize {
        self.transactions
            .iter()
            .fold(0usize, |acc, tx| acc.saturating_add(tx.size_bytes()))
    }

    /// Verifica integridad estructural, unicidad de `tx_id` y raíz de Merkle (incluyendo evidencias de equivocación).
    pub fn verify_merkle_root(&self) -> bool {
        if self.transactions.is_empty() || !self.transactions[0].is_coinbase() {
            return false;
        }
        if self.transactions[1..].iter().any(|tx| tx.is_coinbase()) {
            return false;
        }
        if self.equivocations.len() > MAX_BLOCK_EQUIVOCATIONS {
            return false;
        }
        let mut seen = HashSet::with_capacity(self.transactions.len());
        let mut leaves = Vec::with_capacity(self.transactions.len() + self.equivocations.len());
        for tx in &self.transactions {
            let id = tx.tx_id();
            if !seen.insert(id) {
                return false;
            }
            leaves.push(id);
        }
        for (v1, v2) in &self.equivocations {
            leaves.push(hash_equivocation_pair(v1, v2));
        }
        match MerkleTree512::from_leaves(&leaves) {
            Ok(tree) => tree.root() == self.header.tx_merkle_root,
            Err(_) => false,
        }
    }
}
