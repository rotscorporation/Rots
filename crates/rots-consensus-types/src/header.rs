//! Cabecera de bloque (BlockHeader) para consenso BFT con autenticación del proponente.

use rots_crypto_hash::{hash512_with_domain, Hash512, DOMAIN_BLOCK_HEADER};
use rots_types::BlockHeight;

use crate::error::ConsensusTypeError;
use crate::qc::QuorumCertificate;
use crate::shard::ShardId;
use crate::view::ViewNumber;
use crate::vote::Vote;

/// Dominio de separación criptográfica para la firma del proponente sobre `BlockHeader` (Shard 0 / Monolithic).
pub const DOMAIN_BLOCK_PROPOSER_SIG: &[u8] = b"ROTS-BFT-BLOCK-PROPOSER-SIG-V1";
/// Dominio de separación criptográfica para la firma del proponente en shards secundarios (`shard_id > 0`).
pub const DOMAIN_BLOCK_PROPOSER_SIG_SHARD: &[u8] = b"ROTS-BFT-BLOCK-PROPOSER-SIG-SHARD-V1";
/// Dominio de separación para hash de cabecera en shards secundarios (`shard_id > 0`).
pub const DOMAIN_BLOCK_HEADER_SHARD: &[u8] = b"ROTS-BLOCK-HEADER-SHARD-V1";

/// Cabecera canónica de un bloque en ROTS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    /// Hash512 del bloque padre.
    pub parent_hash: Hash512,
    /// Altura del bloque en la cadena.
    pub height: BlockHeight,
    /// Vista BFT en la que fue propuesto este bloque.
    pub view: ViewNumber,
    /// Raíz de Merkle de las transacciones (BLAKE3-512).
    pub tx_merkle_root: Hash512,
    /// Compromiso de raíz del estado UTXO después de ejecutar este bloque.
    pub state_root: Hash512,
    /// Marca de tiempo Unix en segundos.
    pub timestamp: u64,
    /// Identificador del validador proponente.
    pub proposer: Hash512,
    /// Certificado de Quórum (QC) que justifica esta propuesta enlazando al bloque padre.
    pub justify_qc: QuorumCertificate,
    /// Firma post-cuántica del proponente sobre `proposal_sign_digest()` (excluida del block_hash).
    pub proposer_signature: Vec<u8>,
    /// Raíz Merkle de recibos cross-shard salientes generados por este bloque (`Hash512::ZERO` si no hay).
    pub outgoing_receipts_root: Hash512,
}

impl BlockHeader {
    /// Serializa los campos canónicos de la cabecera para el cálculo del hash del bloque.
    pub fn to_bytes_for_hash(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(if self.outgoing_receipts_root.is_zero() { 344 } else { 408 });
        buf.extend_from_slice(self.parent_hash.as_bytes());
        buf.extend_from_slice(&self.height.as_u64().to_le_bytes());
        buf.extend_from_slice(&self.view.as_u64().to_le_bytes());
        buf.extend_from_slice(self.tx_merkle_root.as_bytes());
        buf.extend_from_slice(self.state_root.as_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(self.proposer.as_bytes());
        buf.extend_from_slice(self.justify_qc.digest().as_bytes());
        if !self.outgoing_receipts_root.is_zero() {
            buf.extend_from_slice(self.outgoing_receipts_root.as_bytes());
        }
        buf
    }

    /// Calcula el identificador canónico unívoco del bloque (BlockHash) como Hash512 (Shard 0 / Monolithic).
    pub fn block_hash(&self) -> Hash512 {
        let data = self.to_bytes_for_hash();
        hash512_with_domain(DOMAIN_BLOCK_HEADER, &data)
    }

    /// Calcula el identificador canónico del bloque vinculado estrictamente a `shard_id`
    /// (en `ShardId::BEACON` es 100 % idéntico a `block_hash()`).
    pub fn block_hash_for_shard(&self, shard_id: ShardId) -> Hash512 {
        if shard_id.is_beacon() {
            return self.block_hash();
        }
        let mut data = self.to_bytes_for_hash();
        data.extend_from_slice(&shard_id.as_u16().to_le_bytes());
        hash512_with_domain(DOMAIN_BLOCK_HEADER_SHARD, &data)
    }

    /// Digest canónico con separación de dominio sobre el cual firma el proponente (Shard 0 / Monolithic).
    pub fn proposal_sign_digest(&self) -> Hash512 {
        hash512_with_domain(DOMAIN_BLOCK_PROPOSER_SIG, self.block_hash().as_bytes())
    }

    /// Digest canónico de firma del proponente vinculado estrictamente a `shard_id` (anti-replay cross-shard).
    pub fn proposal_sign_digest_for_shard(&self, shard_id: ShardId) -> Hash512 {
        if shard_id.is_beacon() {
            return self.proposal_sign_digest();
        }
        let mut buf = [0u8; 66];
        buf[0..2].copy_from_slice(&shard_id.as_u16().to_le_bytes());
        buf[2..66].copy_from_slice(self.block_hash_for_shard(shard_id).as_bytes());
        hash512_with_domain(DOMAIN_BLOCK_PROPOSER_SIG_SHARD, &buf)
    }

    /// Verifica criptográficamente `proposer_signature` contra la clave pública del líder esperado.
    pub fn verify_proposer_signature(
        &self,
        expected_leader_pk: &[u8],
    ) -> Result<(), ConsensusTypeError> {
        self.verify_proposer_signature_for_shard(expected_leader_pk, ShardId::BEACON)
    }

    /// Verifica criptográficamente `proposer_signature` vinculándola estrictamente a `shard_id`.
    pub fn verify_proposer_signature_for_shard(
        &self,
        expected_leader_pk: &[u8],
        shard_id: ShardId,
    ) -> Result<(), ConsensusTypeError> {
        if self.proposer_signature.is_empty() {
            return Err(ConsensusTypeError::InvalidSignature {
                voter: self.proposer,
                reason: "Cabecera de bloque carece de firma del proponente".into(),
            });
        }
        let digest = self.proposal_sign_digest_for_shard(shard_id);
        Vote::verify_signature_bytes(
            expected_leader_pk,
            &self.proposer_signature,
            digest.as_bytes(),
        )
        .map_err(|reason| ConsensusTypeError::InvalidSignature {
            voter: self.proposer,
            reason,
        })
    }
}
