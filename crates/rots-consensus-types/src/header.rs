//! Cabecera de bloque (BlockHeader) para consenso BFT con autenticación del proponente.

use rots_crypto_hash::{hash512_with_domain, Hash512, DOMAIN_BLOCK_HEADER};
use rots_types::BlockHeight;

use crate::error::ConsensusTypeError;
use crate::qc::QuorumCertificate;
use crate::view::ViewNumber;
use crate::vote::Vote;

/// Dominio de separación criptográfica para la firma del proponente sobre `BlockHeader`.
pub const DOMAIN_BLOCK_PROPOSER_SIG: &[u8] = b"ROTS-BFT-BLOCK-PROPOSER-SIG-V1";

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
}

impl BlockHeader {
    /// Serializa los campos canónicos de la cabecera para el cálculo del hash del bloque.
    pub fn to_bytes_for_hash(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(self.parent_hash.as_bytes());
        buf.extend_from_slice(&self.height.as_u64().to_le_bytes());
        buf.extend_from_slice(&self.view.as_u64().to_le_bytes());
        buf.extend_from_slice(self.tx_merkle_root.as_bytes());
        buf.extend_from_slice(self.state_root.as_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(self.proposer.as_bytes());
        buf.extend_from_slice(self.justify_qc.digest().as_bytes());
        buf
    }

    /// Calcula el identificador canónico unívoco del bloque (BlockHash) como Hash512.
    pub fn block_hash(&self) -> Hash512 {
        let data = self.to_bytes_for_hash();
        hash512_with_domain(DOMAIN_BLOCK_HEADER, &data)
    }

    /// Digest canónico con separación de dominio sobre el cual firma el proponente.
    pub fn proposal_sign_digest(&self) -> Hash512 {
        hash512_with_domain(DOMAIN_BLOCK_PROPOSER_SIG, self.block_hash().as_bytes())
    }

    /// Verifica criptográficamente `proposer_signature` contra la clave pública del líder esperado.
    pub fn verify_proposer_signature(
        &self,
        expected_leader_pk: &[u8],
    ) -> Result<(), ConsensusTypeError> {
        if self.proposer_signature.is_empty() {
            return Err(ConsensusTypeError::InvalidSignature {
                voter: self.proposer,
                reason: "Cabecera de bloque carece de firma del proponente".into(),
            });
        }
        let digest = self.proposal_sign_digest();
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
