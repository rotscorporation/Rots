//! Estructura de Bloque completo (Cabecera + Transacciones).

use std::collections::HashSet;
use rots_crypto_hash::{hash512_with_domain, Hash512, MerkleTree512};
use rots_crypto_zk::BatchSignatureProof;
use rots_tx::Transaction;

use crate::error::ConsensusTypeError;
use crate::header::BlockHeader;
use crate::shard::{ProvenCrossShardReceipt, ShardHeaderAnchor, ShardId};
use crate::vote::Vote;

/// Límite máximo canónico de peso de bloque en bytes (4 MB).
pub const MAX_BLOCK_WEIGHT_BYTES: usize = 4 * 1024 * 1024;
/// Límite máximo de evidencias de equivocación por bloque (anti-DoS).
pub const MAX_BLOCK_EQUIVOCATIONS: usize = 64;
/// Límite máximo de anclajes de cabeceras de shards por bloque (anti-DoS).
pub const MAX_SHARD_ANCHORS_PER_BLOCK: usize = 64;
/// Límite máximo de recibos cross-shard entrantes por bloque (anti-DoS).
pub const MAX_INCOMING_RECEIPTS_PER_BLOCK: usize = 4_096;
/// Dominio para hashear evidencias de equivocación dentro de la raíz Merkle del bloque.
pub const DOMAIN_BLOCK_EQUIVOCATION_LEAF: &[u8] = b"ROTS-BFT-EQUIVOCATION-LEAF-V1";
/// Dominio para hashear evidencias de equivocación multi-shard (`ShardId` explícito) en `tx_merkle_root`.
pub const DOMAIN_BLOCK_SHARD_EQUIVOCATION_LEAF: &[u8] = b"ROTS-BFT-SHARD-EQUIVOCATION-LEAF-V1";
/// Dominio para comprometer la prueba STARK agregada de firmas dentro de `tx_merkle_root`.
pub const DOMAIN_BLOCK_BATCH_SIG_LEAF: &[u8] = b"ROTS-BFT-BATCH-SIG-LEAF-V1";

/// Calcula el hash canónico de una evidencia de equivocación etiquetada con `shard_id` (ALTA-02).
pub fn hash_shard_equivocation(shard_id: ShardId, v1: &Vote, v2: &Vote) -> Hash512 {
    if shard_id.is_beacon() {
        return hash_equivocation_pair(v1, v2);
    }
    let (a, b) = if v1.block_hash.as_bytes() <= v2.block_hash.as_bytes() {
        (v1, v2)
    } else {
        (v2, v1)
    };
    let mut buf = Vec::with_capacity(2 + 256 + a.signature.len() + b.signature.len());
    buf.extend_from_slice(&shard_id.as_u16().to_le_bytes());
    for v in [a, b] {
        buf.extend_from_slice(v.block_hash.as_bytes());
        buf.extend_from_slice(&v.view.as_u64().to_le_bytes());
        buf.extend_from_slice(&v.height.as_u64().to_le_bytes());
        buf.extend_from_slice(v.voter.as_bytes());
        buf.extend_from_slice(&(v.signature.len() as u32).to_le_bytes());
        buf.extend_from_slice(&v.signature);
    }
    hash512_with_domain(DOMAIN_BLOCK_SHARD_EQUIVOCATION_LEAF, &buf)
}

/// Calcula el hash canónico de `BatchSignatureProof` para comprometerlo en `tx_merkle_root`.
pub fn hash_batch_sig_proof(proof: &BatchSignatureProof) -> Hash512 {
    hash512_with_domain(DOMAIN_BLOCK_BATCH_SIG_LEAF, &proof.to_bytes())
}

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
    /// Evidencias de equivocación BFT `(vote1, vote2)` incluidas on-chain para slashing determinista (Shard 0).
    pub equivocations: Vec<(Vote, Vote)>,
    /// Evidencias de equivocación BFT de shards secundarios `(shard_id, vote1, vote2)` para slashing en Shard 0 (ALTA-02).
    pub shard_equivocations: Vec<(ShardId, Vote, Vote)>,
    /// Prueba STARK agregada opcional (`BatchSigAir`) que autoriza todas las entradas `Poseidon2-XMSS` del bloque.
    pub batch_sig_proof: Option<BatchSignatureProof>,
    /// Anclajes ligeros de cabeceras de shards `1..S-1` incluidos en bloques de Shard 0 (vacío en `Monolithic`).
    pub shard_anchors: Vec<ShardHeaderAnchor>,
    /// Recibos cross-shard entrantes acreditados en este bloque con su prueba de inclusión Merkle (vacío en `Monolithic`).
    pub incoming_receipts: Vec<ProvenCrossShardReceipt>,
}

impl Block {
    /// Construye un nuevo bloque validando Coinbase, unicidad de `tx_id`, peso máximo y raíz Merkle.
    pub fn new(header: BlockHeader, transactions: Vec<Transaction>) -> Result<Self, ConsensusTypeError> {
        Self::new_sharded(header, transactions, Vec::new(), None, Vec::new(), Vec::new())
    }

    /// Construye un nuevo bloque incluyendo evidencias de equivocación on-chain comprometidas en `tx_merkle_root`.
    pub fn new_with_equivocations(
        header: BlockHeader,
        transactions: Vec<Transaction>,
        equivocations: Vec<(Vote, Vote)>,
    ) -> Result<Self, ConsensusTypeError> {
        Self::new_sharded(header, transactions, equivocations, None, Vec::new(), Vec::new())
    }

    /// Construye un bloque completo con evidencias de equivocación y prueba STARK agregada de firmas opcional.
    pub fn new_full(
        header: BlockHeader,
        transactions: Vec<Transaction>,
        equivocations: Vec<(Vote, Vote)>,
        batch_sig_proof: Option<BatchSignatureProof>,
    ) -> Result<Self, ConsensusTypeError> {
        Self::new_sharded(header, transactions, equivocations, batch_sig_proof, Vec::new(), Vec::new())
    }

    /// Construye un bloque completo con soporte opcional de `shard_anchors` e `incoming_receipts`.
    /// Cuando ambos vectores están vacíos, la raíz Merkle y el peso son 100 % idénticos al modo `Monolithic`.
    pub fn new_sharded(
        header: BlockHeader,
        transactions: Vec<Transaction>,
        equivocations: Vec<(Vote, Vote)>,
        batch_sig_proof: Option<BatchSignatureProof>,
        shard_anchors: Vec<ShardHeaderAnchor>,
        incoming_receipts: Vec<ProvenCrossShardReceipt>,
    ) -> Result<Self, ConsensusTypeError> {
        Self::new_sharded_full(
            header,
            transactions,
            equivocations,
            Vec::new(),
            batch_sig_proof,
            shard_anchors,
            incoming_receipts,
        )
    }

    /// Construye un bloque completo con soporte de `shard_equivocations` para slashing multi-shard (ALTA-02).
    #[allow(clippy::too_many_arguments)]
    pub fn new_sharded_full(
        header: BlockHeader,
        transactions: Vec<Transaction>,
        equivocations: Vec<(Vote, Vote)>,
        shard_equivocations: Vec<(ShardId, Vote, Vote)>,
        batch_sig_proof: Option<BatchSignatureProof>,
        shard_anchors: Vec<ShardHeaderAnchor>,
        incoming_receipts: Vec<ProvenCrossShardReceipt>,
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

        if equivocations.len().saturating_add(shard_equivocations.len()) > MAX_BLOCK_EQUIVOCATIONS {
            return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                "Cantidad de evidencias de equivocación ({}) excede el máximo ({MAX_BLOCK_EQUIVOCATIONS})",
                equivocations.len().saturating_add(shard_equivocations.len())
            )));
        }
        if shard_anchors.len() > MAX_SHARD_ANCHORS_PER_BLOCK {
            return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                "Cantidad de anclajes de shard ({}) excede MAX_SHARD_ANCHORS_PER_BLOCK ({MAX_SHARD_ANCHORS_PER_BLOCK})",
                shard_anchors.len()
            )));
        }
        if incoming_receipts.len() > MAX_INCOMING_RECEIPTS_PER_BLOCK {
            return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                "Cantidad de recibos cross-shard entrantes ({}) excede MAX_INCOMING_RECEIPTS_PER_BLOCK ({MAX_INCOMING_RECEIPTS_PER_BLOCK})",
                incoming_receipts.len()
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

        const MAX_EQUIV_SIG_BYTES: usize = 16_384;
        for (v1, v2) in &equivocations {
            if v1.signature.len() > MAX_EQUIV_SIG_BYTES || v2.signature.len() > MAX_EQUIV_SIG_BYTES {
                return Err(ConsensusTypeError::InvalidBlockStructure(
                    "Firma de equivocación excede el límite máximo de 16 KiB".into(),
                ));
            }
            let eq_weight = 168usize
                .saturating_add(v1.signature.len())
                .saturating_add(v2.signature.len());
            total_weight = total_weight.saturating_add(eq_weight);
            if total_weight > MAX_BLOCK_WEIGHT_BYTES {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "Peso total del bloque con equivocations ({total_weight} B) excede MAX_BLOCK_WEIGHT_BYTES ({MAX_BLOCK_WEIGHT_BYTES} B)"
                )));
            }
            leaves.push(hash_equivocation_pair(v1, v2));
        }
        for (sid, v1, v2) in &shard_equivocations {
            if v1.signature.len() > MAX_EQUIV_SIG_BYTES || v2.signature.len() > MAX_EQUIV_SIG_BYTES {
                return Err(ConsensusTypeError::InvalidBlockStructure(
                    "Firma de equivocación multi-shard excede el límite máximo de 16 KiB".into(),
                ));
            }
            let eq_weight = 170usize
                .saturating_add(v1.signature.len())
                .saturating_add(v2.signature.len());
            total_weight = total_weight.saturating_add(eq_weight);
            if total_weight > MAX_BLOCK_WEIGHT_BYTES {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "Peso total del bloque con shard_equivocations ({total_weight} B) excede MAX_BLOCK_WEIGHT_BYTES ({MAX_BLOCK_WEIGHT_BYTES} B)"
                )));
            }
            leaves.push(hash_shard_equivocation(*sid, v1, v2));
        }
        if let Some(ref proof) = batch_sig_proof {
            let proof_bytes = proof.to_bytes();
            total_weight = total_weight.saturating_add(proof_bytes.len());
            if total_weight > MAX_BLOCK_WEIGHT_BYTES {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "Peso total del bloque con BatchSignatureProof ({total_weight} B) excede MAX_BLOCK_WEIGHT_BYTES ({MAX_BLOCK_WEIGHT_BYTES} B)"
                )));
            }
            leaves.push(hash512_with_domain(DOMAIN_BLOCK_BATCH_SIG_LEAF, &proof_bytes));
        }

        for anchor in &shard_anchors {
            total_weight = total_weight.saturating_add(anchor.serialized_weight_bytes());
            if total_weight > MAX_BLOCK_WEIGHT_BYTES {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "Peso total del bloque con shard_anchors ({total_weight} B) excede MAX_BLOCK_WEIGHT_BYTES ({MAX_BLOCK_WEIGHT_BYTES} B)"
                )));
            }
            leaves.push(anchor.anchor_hash());
        }
        for proven in &incoming_receipts {
            total_weight = total_weight.saturating_add(proven.serialized_len());
            if total_weight > MAX_BLOCK_WEIGHT_BYTES {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "Peso total del bloque con incoming_receipts ({total_weight} B) excede MAX_BLOCK_WEIGHT_BYTES ({MAX_BLOCK_WEIGHT_BYTES} B)"
                )));
            }
            leaves.push(proven.receipt.receipt_id());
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
            shard_equivocations,
            batch_sig_proof,
            shard_anchors,
            incoming_receipts,
        })
    }

    /// Retorna el hash canónico del bloque (Shard 0 / Monolithic).
    #[inline]
    pub fn block_hash(&self) -> Hash512 {
        self.header.block_hash()
    }

    /// Retorna el hash canónico del bloque vinculado a `shard_id`.
    #[inline]
    pub fn block_hash_for_shard(&self, shard_id: ShardId) -> Hash512 {
        self.header.block_hash_for_shard(shard_id)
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

    /// Peso total en bytes de todas las transacciones, equivocaciones, batch STARK, anclajes y recibos del bloque.
    pub fn total_tx_weight_bytes(&self) -> usize {
        let tx_weight = self
            .transactions
            .iter()
            .fold(0usize, |acc, tx| acc.saturating_add(tx.size_bytes()));
        let equiv_weight = self.equivocations.iter().fold(0usize, |acc, (v1, v2)| {
            acc.saturating_add(168)
                .saturating_add(v1.signature.len())
                .saturating_add(v2.signature.len())
        });
        let shard_equiv_weight = self.shard_equivocations.iter().fold(0usize, |acc, (_, v1, v2)| {
            acc.saturating_add(170)
                .saturating_add(v1.signature.len())
                .saturating_add(v2.signature.len())
        });
        let batch_sig_weight = self
            .batch_sig_proof
            .as_ref()
            .map(|p| p.to_bytes().len())
            .unwrap_or(0);
        let anchors_weight = self
            .shard_anchors
            .iter()
            .fold(0usize, |acc, a| acc.saturating_add(a.serialized_weight_bytes()));
        let receipts_weight = self
            .incoming_receipts
            .iter()
            .fold(0usize, |acc, r| acc.saturating_add(r.serialized_len()));
        tx_weight
            .saturating_add(equiv_weight)
            .saturating_add(shard_equiv_weight)
            .saturating_add(batch_sig_weight)
            .saturating_add(anchors_weight)
            .saturating_add(receipts_weight)
    }

    /// Verifica integridad estructural, límites de peso/cantidad, unicidad de `tx_id` y raíz de Merkle.
    pub fn verify_merkle_root(&self) -> bool {
        if self.transactions.is_empty() || !self.transactions[0].is_coinbase() {
            return false;
        }
        if self.transactions[1..].iter().any(|tx| tx.is_coinbase()) {
            return false;
        }
        if self.equivocations.len().saturating_add(self.shard_equivocations.len())
            > MAX_BLOCK_EQUIVOCATIONS
            || self.shard_anchors.len() > MAX_SHARD_ANCHORS_PER_BLOCK
            || self.incoming_receipts.len() > MAX_INCOMING_RECEIPTS_PER_BLOCK
        {
            return false;
        }
        let mut total_weight = 0usize;
        let mut seen = HashSet::with_capacity(self.transactions.len());
        let mut leaves = Vec::with_capacity(
            self.transactions.len()
                + self.equivocations.len()
                + self.shard_anchors.len()
                + self.incoming_receipts.len()
                + 1,
        );
        for tx in &self.transactions {
            let id = tx.tx_id();
            if !seen.insert(id) {
                return false;
            }
            total_weight = total_weight.saturating_add(tx.size_bytes());
            if total_weight > MAX_BLOCK_WEIGHT_BYTES {
                return false;
            }
            leaves.push(id);
        }
        const MAX_EQUIV_SIG_BYTES: usize = 16_384;
        for (v1, v2) in &self.equivocations {
            if v1.signature.len() > MAX_EQUIV_SIG_BYTES || v2.signature.len() > MAX_EQUIV_SIG_BYTES {
                return false;
            }
            let eq_weight = 168usize
                .saturating_add(v1.signature.len())
                .saturating_add(v2.signature.len());
            total_weight = total_weight.saturating_add(eq_weight);
            if total_weight > MAX_BLOCK_WEIGHT_BYTES {
                return false;
            }
            leaves.push(hash_equivocation_pair(v1, v2));
        }
        for (sid, v1, v2) in &self.shard_equivocations {
            if v1.signature.len() > MAX_EQUIV_SIG_BYTES || v2.signature.len() > MAX_EQUIV_SIG_BYTES {
                return false;
            }
            let eq_weight = 170usize
                .saturating_add(v1.signature.len())
                .saturating_add(v2.signature.len());
            total_weight = total_weight.saturating_add(eq_weight);
            if total_weight > MAX_BLOCK_WEIGHT_BYTES {
                return false;
            }
            leaves.push(hash_shard_equivocation(*sid, v1, v2));
        }
        if let Some(ref proof) = self.batch_sig_proof {
            let proof_bytes = proof.to_bytes();
            total_weight = total_weight.saturating_add(proof_bytes.len());
            if total_weight > MAX_BLOCK_WEIGHT_BYTES {
                return false;
            }
            leaves.push(hash512_with_domain(DOMAIN_BLOCK_BATCH_SIG_LEAF, &proof_bytes));
        }
        for anchor in &self.shard_anchors {
            total_weight = total_weight.saturating_add(anchor.serialized_weight_bytes());
            if total_weight > MAX_BLOCK_WEIGHT_BYTES {
                return false;
            }
            leaves.push(anchor.anchor_hash());
        }
        for proven in &self.incoming_receipts {
            total_weight = total_weight.saturating_add(proven.serialized_len());
            if total_weight > MAX_BLOCK_WEIGHT_BYTES {
                return false;
            }
            leaves.push(proven.receipt.receipt_id());
        }
        match MerkleTree512::from_leaves(&leaves) {
            Ok(tree) => tree.root() == self.header.tx_merkle_root,
            Err(_) => false,
        }
    }

    /// Construye el vector canónico completo de hojas del árbol Merkle del bloque
    /// (transacciones, equivocaciones, prueba STARK de lote, anclas de shard y recibos entrantes)
    /// en paridad exacta 1:1 con `verify_merkle_root()` (AUD-M01).
    pub fn merkle_leaves(&self) -> Vec<Hash512> {
        let mut leaves = Vec::with_capacity(
            self.transactions.len()
                + self.equivocations.len()
                + self.shard_equivocations.len()
                + self.shard_anchors.len()
                + self.incoming_receipts.len()
                + 1,
        );
        for tx in &self.transactions {
            leaves.push(tx.tx_id());
        }
        for (v1, v2) in &self.equivocations {
            leaves.push(hash_equivocation_pair(v1, v2));
        }
        for (sid, v1, v2) in &self.shard_equivocations {
            leaves.push(hash_shard_equivocation(*sid, v1, v2));
        }
        if let Some(ref proof) = self.batch_sig_proof {
            let proof_bytes = proof.to_bytes();
            leaves.push(hash512_with_domain(DOMAIN_BLOCK_BATCH_SIG_LEAF, &proof_bytes));
        }
        for anchor in &self.shard_anchors {
            leaves.push(anchor.anchor_hash());
        }
        for proven in &self.incoming_receipts {
            leaves.push(proven.receipt.receipt_id());
        }
        leaves
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qc::QuorumCertificate;
    use crate::shard::CrossShardReceipt;
    use crate::view::ViewNumber;
    use rots_crypto_hash::MerkleProof;
    use rots_tx::CoinbaseBuilder;
    use rots_types::{Amount, BlockHeight};

    #[test]
    fn test_block_weight_limit_rejects_oversized_incoming_receipts_and_anchors() {
        let cb = CoinbaseBuilder::build(
            BlockHeight::new(1),
            Amount::from_atomic(1000),
            Hash512::from_bytes([0x11; 64]),
            b"cb",
        )
        .unwrap();

        // 1. Exceder MAX_SHARD_ANCHORS_PER_BLOCK (> 64)
        let dummy_anchor = ShardHeaderAnchor {
            shard_id: ShardId(1),
            height: BlockHeight::new(1),
            view: ViewNumber::new(1),
            block_hash: Hash512::from_bytes([0x22; 64]),
            state_root: Hash512::from_bytes([0x33; 64]),
            outgoing_receipts_root: Hash512::ZERO,
            qc: QuorumCertificate::genesis(),
            header_binding: None,
        };
        let too_many_anchors = vec![dummy_anchor.clone(); MAX_SHARD_ANCHORS_PER_BLOCK + 1];
        let header = BlockHeader {
            parent_hash: Hash512::ZERO,
            height: BlockHeight::new(1),
            view: ViewNumber::new(1),
            tx_merkle_root: Hash512::ZERO,
            state_root: Hash512::ZERO,
            timestamp: 1,
            proposer: Hash512::ZERO,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
        };
        assert!(Block::new_sharded(
            header.clone(),
            vec![cb.clone()],
            Vec::new(),
            None,
            too_many_anchors,
            Vec::new(),
        )
        .is_err());

        // 2. Exceder MAX_BLOCK_WEIGHT_BYTES mediante shard_anchors con QC inflado
        let mut huge_anchor = dummy_anchor;
        huge_anchor.qc.signatures = vec![(Hash512::from_bytes([0xAA; 64]), vec![0xBB; MAX_BLOCK_WEIGHT_BYTES])];
        assert!(Block::new_sharded(
            header.clone(),
            vec![cb.clone()],
            Vec::new(),
            None,
            vec![huge_anchor],
            Vec::new(),
        )
        .is_err());

        // 3. Exceder MAX_INCOMING_RECEIPTS_PER_BLOCK (> 4096)
        let dummy_receipt = ProvenCrossShardReceipt {
            receipt: CrossShardReceipt {
                source_shard: ShardId(0),
                dest_shard: ShardId(1),
                source_height: BlockHeight::new(1),
                source_tx_id: Hash512::from_bytes([0x44; 64]),
                output_index: 0,
                recipient: Hash512::from_bytes([0x55; 64]),
                amount: Amount::from_atomic(500),
                is_coinbase: false,
                is_unbond_request: false,
            },
            merkle_proof: MerkleProof::new(0, 1, Vec::new()),
        };
        let too_many_receipts = vec![dummy_receipt; MAX_INCOMING_RECEIPTS_PER_BLOCK + 1];
        assert!(Block::new_sharded(
            header,
            vec![cb],
            Vec::new(),
            None,
            Vec::new(),
            too_many_receipts,
        )
        .is_err());
    }
}
