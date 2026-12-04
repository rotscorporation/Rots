//! Motor de lógica y deduplicación de difusión Gossip para ROTS.

use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_storage::StorageCodec;

use super::cache::GossipCache;
use crate::message::types::NetworkMessage;

/// Dominio de separación estricto para identificar listas de inclusión (crLists) en gossip.
pub const DOMAIN_CRLIST_GOSSIP_ID: &[u8] = b"ROTS-CRLIST-ID-V1";

/// Dominio de separación estricto para identificar certificados de quórum (QCs) en gossip.
pub const DOMAIN_QC_GOSSIP_ID: &[u8] = b"ROTS-QC-ID-V1";

/// Dominio de separación estricto para identificar votos individuales BFT en gossip.
pub const DOMAIN_VOTE_GOSSIP_ID: &[u8] = b"ROTS-VOTE-GOSSIP-ID-V1";

/// Motor de gossip para filtrar y deduplicar mensajes de difusión en la red ROTS.
#[derive(Clone, Debug, Default)]
pub struct GossipEngine {
    cache: GossipCache,
}

impl GossipEngine {
    /// Inicializa un nuevo motor de gossip con la capacidad de caché predeterminada.
    pub fn new() -> Self {
        Self {
            cache: GossipCache::default(),
        }
    }

    /// Inicializa un motor de gossip con capacidad personalizada.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            cache: GossipCache::new(capacity),
        }
    }

    /// Calcula el identificador determinista único de un mensaje de gossip si aplica.
    pub fn compute_message_id(msg: &NetworkMessage) -> Option<Hash512> {
        match msg {
            NetworkMessage::GossipTx { tx } => Some(tx.tx_id()),
            NetworkMessage::GossipBlock { block } => Some(block.block_hash()),
            NetworkMessage::GossipVote { vote } => {
                let digest = vote.digest();
                let mut buf = Vec::with_capacity(128 + vote.signature.len());
                buf.extend_from_slice(digest.as_bytes());
                buf.extend_from_slice(vote.voter.as_bytes());
                buf.extend_from_slice(&vote.signature);
                Some(hash512_with_domain(DOMAIN_VOTE_GOSSIP_ID, &buf))
            }
            NetworkMessage::GossipQc { qc } => {
                let bytes = StorageCodec::encode_qc(qc);
                Some(hash512_with_domain(DOMAIN_QC_GOSSIP_ID, &bytes))
            }
            NetworkMessage::GossipCrList { cr_list } => {
                let mut buf = Vec::new();
                for tx_id in cr_list.tx_ids() {
                    buf.extend_from_slice(tx_id.as_bytes());
                }
                Some(hash512_with_domain(DOMAIN_CRLIST_GOSSIP_ID, &buf))
            }
            NetworkMessage::GossipSignedCrList { signed_cr_list } => {
                let digest = signed_cr_list.signing_digest();
                let mut buf = Vec::with_capacity(64 + signed_cr_list.signature.len());
                buf.extend_from_slice(digest.as_bytes());
                buf.extend_from_slice(&signed_cr_list.signature);
                Some(hash512_with_domain(b"ROTS-SIGNED-CRLIST-GOSSIP-V1", &buf))
            }
            NetworkMessage::GossipEncryptedTx { entry } => Some(entry.blind_id),
            NetworkMessage::GossipDecryptionShare { blind_id, share } => {
                let mut buf = Vec::with_capacity(64 + 68);
                buf.extend_from_slice(blind_id.as_bytes());
                buf.extend_from_slice(&share.to_bytes());
                Some(hash512_with_domain(b"ROTS-DECRYPTION-SHARE-GOSSIP-V1", &buf))
            }
            NetworkMessage::GossipCompactBlock {
                header,
                coinbase,
                short_tx_ids,
            } => {
                // Incluir cabecera, coinbase y todos los short_tx_ids para evitar envenenamiento de caché
                let mut buf = Vec::with_capacity(128 + 4 + short_tx_ids.len() * 16);
                buf.extend_from_slice(header.block_hash().as_bytes());
                buf.extend_from_slice(coinbase.tx_id().as_bytes());
                buf.extend_from_slice(&(short_tx_ids.len() as u32).to_le_bytes());
                for sid in short_tx_ids {
                    buf.extend_from_slice(sid);
                }
                Some(hash512_with_domain(b"ROTS-COMPACT-BLOCK-V2", &buf))
            }
            NetworkMessage::GossipTimeoutVote { timeout_vote } => {
                let mut buf = Vec::with_capacity(64 + 8 + 8 + timeout_vote.signature.len());
                buf.extend_from_slice(timeout_vote.voter_id.as_bytes());
                buf.extend_from_slice(&timeout_vote.view.as_u64().to_le_bytes());
                buf.extend_from_slice(&timeout_vote.high_qc_view.as_u64().to_le_bytes());
                buf.extend_from_slice(&timeout_vote.signature);
                Some(hash512_with_domain(b"ROTS-TIMEOUT-VOTE-V2", &buf))
            }
            NetworkMessage::GossipTimeoutCert { timeout_cert } => {
                // Usar el digest completo del TC (firmantes, firmas y high_qc) para evitar envenenamiento de caché
                Some(timeout_cert.digest())
            }
            _ => None,
        }
    }

    /// Comprueba si el mensaje es de gossip y si es nuevo (no visto anteriormente).
    /// Si es nuevo, lo almacena en la caché de deduplicación y devuelve `true`.
    pub fn process_inbound(&mut self, msg: &NetworkMessage) -> bool {
        if let Some(msg_id) = Self::compute_message_id(msg) {
            self.cache.insert(msg_id)
        } else {
            true
        }
    }

    /// Registra un mensaje saliente generado localmente para evitar procesarlo de vuelta si un par lo retransmite.
    pub fn register_outbound(&mut self, msg: &NetworkMessage) {
        if let Some(msg_id) = Self::compute_message_id(msg) {
            self.cache.insert(msg_id);
        }
    }
}
