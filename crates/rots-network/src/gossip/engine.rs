//! Motor de lógica y deduplicación de difusión Gossip para ROTS.

use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_storage::StorageCodec;

use super::cache::GossipCache;
use crate::message::types::NetworkMessage;

/// Dominio de separación estricto para identificar listas de inclusión (crLists) en gossip.
pub const DOMAIN_CRLIST_GOSSIP_ID: &[u8] = b"ROTS-CRLIST-ID-V1";

/// Dominio de separación estricto para identificar certificados de quórum (QCs) en gossip.
pub const DOMAIN_QC_GOSSIP_ID: &[u8] = b"ROTS-QC-ID-V1";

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
            NetworkMessage::GossipVote { vote } => Some(vote.digest()),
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
            _ => None,
        }
    }

    /// Comprueba si el mensaje es de gossip y si es nuevo (no visto anteriormente).
    /// Si es nuevo, lo almacena en la caché de deduplicación y devuelve `true`.
    pub fn process_inbound(&mut self, msg: &NetworkMessage) -> bool {
        if let Some(msg_id) = Self::compute_message_id(msg) {
            self.cache.insert(msg_id)
        } else {
            // Los mensajes que no son de gossip (ej. Ping, Handshake, GetBlocks) no se deduplican en caché de gossip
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
