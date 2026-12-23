//! Motor de lógica y deduplicación de difusión Gossip para ROTS.

use std::collections::{HashMap, HashSet, VecDeque};
use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_storage::StorageCodec;

use super::cache::GossipCache;
use crate::message::types::NetworkMessage;

/// Capacidad máxima de la caché de payloads recientes para responder solicitudes `IWant` de GossipSub.
const MAX_RECENT_PAYLOADS: usize = 512;

/// Dominio de separación estricto para identificar listas de inclusión (crLists) en gossip.
pub const DOMAIN_CRLIST_GOSSIP_ID: &[u8] = b"ROTS-CRLIST-ID-V1";

/// Dominio de separación estricto para identificar certificados de quórum (QCs) en gossip.
pub const DOMAIN_QC_GOSSIP_ID: &[u8] = b"ROTS-QC-ID-V1";

/// Dominio de separación estricto para identificar votos individuales BFT en gossip.
pub const DOMAIN_VOTE_GOSSIP_ID: &[u8] = b"ROTS-VOTE-GOSSIP-ID-V1";

/// Tópico reservado para Shard 0 (Beacon / Global), siempre suscrito.
pub const TOPIC_BEACON: u8 = 0;

/// Motor de gossip para filtrar, deduplicar y servir payloads `IHAVE`/`IWANT` aislados por `topic: u8`.
#[derive(Clone, Debug)]
pub struct GossipEngine {
    cache: GossipCache,
    /// A-02: Aislamiento estricto por `(topic, short_id)` para impedir envenenamiento cross-topic.
    seen_short_ids: HashSet<(u8, [u8; 32])>,
    seen_short_order: VecDeque<(u8, [u8; 32])>,
    recent_payloads: HashMap<[u8; 32], NetworkMessage>,
    recent_payload_order: VecDeque<[u8; 32]>,
    /// Tópicos de shard a los que este nodo está suscrito (`0` = Beacon siempre presente).
    subscribed_topics: HashSet<u8>,
    /// Índice `(topic, short_id) -> payload` para aislar respuestas `IWant` por shard.
    topic_payloads: HashMap<(u8, [u8; 32]), NetworkMessage>,
    topic_payload_order: VecDeque<(u8, [u8; 32])>,
}

impl Default for GossipEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl GossipEngine {
    /// Inicializa un nuevo motor de gossip suscrito por defecto a `TOPIC_BEACON` (0).
    pub fn new() -> Self {
        let mut subscribed_topics = HashSet::new();
        subscribed_topics.insert(TOPIC_BEACON);
        Self {
            cache: GossipCache::default(),
            seen_short_ids: HashSet::new(),
            seen_short_order: VecDeque::new(),
            recent_payloads: HashMap::new(),
            recent_payload_order: VecDeque::new(),
            subscribed_topics,
            topic_payloads: HashMap::new(),
            topic_payload_order: VecDeque::new(),
        }
    }

    /// Inicializa un motor de gossip con capacidad personalizada.
    pub fn with_capacity(capacity: usize) -> Self {
        let mut subscribed_topics = HashSet::new();
        subscribed_topics.insert(TOPIC_BEACON);
        Self {
            cache: GossipCache::new(capacity),
            seen_short_ids: HashSet::new(),
            seen_short_order: VecDeque::new(),
            recent_payloads: HashMap::new(),
            recent_payload_order: VecDeque::new(),
            subscribed_topics,
            topic_payloads: HashMap::new(),
            topic_payload_order: VecDeque::new(),
        }
    }

    /// Suscribe este nodo al tópico de shard `topic` (`0` = Beacon, `1..=63` = shards).
    pub fn subscribe_topic(&mut self, topic: u8) {
        if topic <= 63 {
            self.subscribed_topics.insert(topic);
        }
    }

    /// Desuscribe de un tópico de shard secundario (nunca desuscribe `TOPIC_BEACON = 0`).
    pub fn unsubscribe_topic(&mut self, topic: u8) {
        if topic != TOPIC_BEACON {
            self.subscribed_topics.remove(&topic);
        }
    }

    /// Reemplaza la lista de tópicos suscritos asegurando siempre que `TOPIC_BEACON` (0) permanezca activo
    /// y que todo tópico esté estrictamente en `0..=63` (R2-A08).
    pub fn set_subscribed_topics(&mut self, topics: &[u8]) {
        self.subscribed_topics.clear();
        self.subscribed_topics.insert(TOPIC_BEACON);
        for &t in topics {
            if t <= 63 {
                self.subscribed_topics.insert(t);
            }
        }
    }

    /// Comprueba si este nodo está suscrito al tópico `topic`.
    #[inline]
    pub fn is_subscribed(&self, topic: u8) -> bool {
        self.subscribed_topics.contains(&topic)
    }

    /// Retorna la lista ordenada de tópicos actualmente suscritos (para emitir `SubscribeTopics`).
    pub fn subscribed_topics_list(&self) -> Vec<u8> {
        let mut list: Vec<u8> = self.subscribed_topics.iter().copied().collect();
        list.sort_unstable();
        list
    }

    /// Filtra un anuncio `IHave { topic, ids }` devolviendo únicamente los `short_id` faltantes
    /// SI este nodo está suscrito a `topic` (aislamiento estricto de tráfico sobre Tor/I2P).
    pub fn filter_ihave(&self, topic: u8, ids: &[[u8; 32]]) -> Vec<[u8; 32]> {
        if !self.is_subscribed(topic) {
            return Vec::new();
        }
        let mut seen_req = HashSet::with_capacity(ids.len().min(32));
        ids.iter()
            .copied()
            .filter(|id| seen_req.insert(*id) && !self.has_seen_short_id_for_topic(topic, id))
            .take(32)
            .collect()
    }

    /// Almacena un payload en caché asociado específicamente a `topic` para responder `IWant`.
    /// Aislamiento estricto: los payloads de shards secundarios (`topic != TOPIC_BEACON`) jamás se
    /// copian al mapa global `recent_payloads` para impedir fugas Shard S -> Topic 0 vía `IWant` (AUD4-A03).
    pub fn cache_payload_for_topic(&mut self, topic: u8, msg: &NetworkMessage) {
        if let Some(full_id) = Self::compute_message_id(msg) {
            let sid = Self::short_id(&full_id);
            let key = (topic, sid);
            if !self.topic_payloads.contains_key(&key) {
                if self.topic_payload_order.len() >= MAX_RECENT_PAYLOADS {
                    if let Some(oldest) = self.topic_payload_order.pop_front() {
                        self.topic_payloads.remove(&oldest);
                    }
                }
                self.topic_payload_order.push_back(key);
                self.topic_payloads.insert(key, msg.clone());
            }
        }
        if topic == TOPIC_BEACON {
            self.cache_payload(msg);
        }
    }

    /// Recupera un payload reciente aislado estrictamente por `topic` para responder a un `IWant` (cierra ALTA-03).
    pub fn get_cached_payload_for_topic(
        &self,
        topic: u8,
        short_id: &[u8; 32],
    ) -> Option<NetworkMessage> {
        if !self.is_subscribed(topic) {
            return None;
        }
        self.topic_payloads.get(&(topic, *short_id)).cloned()
    }

    /// A-02: Deriva un identificador de caché aislado por tópico (`topic == 0` conserva el ID base).
    #[inline]
    pub fn topic_scoped_id(topic: u8, base_id: &Hash512) -> Hash512 {
        if topic == TOPIC_BEACON {
            *base_id
        } else {
            let mut buf = [0u8; 65];
            buf[0] = topic;
            buf[1..65].copy_from_slice(base_id.as_bytes());
            hash512_with_domain(b"ROTS-TOPIC-DEDUP-V1", &buf)
        }
    }

    /// Procesa un mensaje entrante etiquetado con `topic: u8`, descartándolo si el nodo no está suscrito.
    /// A-10 / A-02: Aísla deduplicación (`cache` y `seen_short_ids`) y caché `IWant` estrictamente por `topic`.
    pub fn process_inbound_for_topic(&mut self, topic: u8, msg: &NetworkMessage) -> bool {
        if !self.is_subscribed(topic) {
            return false;
        }
        if let Some(msg_id) = Self::compute_message_id(msg) {
            let scoped_id = Self::topic_scoped_id(topic, &msg_id);
            let is_new = self.cache.insert(scoped_id);
            if is_new {
                self.record_short_id_for_topic(topic, &msg_id);
                self.cache_payload_for_topic(topic, msg);
            }
            is_new
        } else {
            true
        }
    }

    /// A-10 / A-02: Registra un mensaje saliente estrictamente en la caché de `topic`.
    pub fn register_outbound_for_topic(&mut self, topic: u8, msg: &NetworkMessage) {
        if let Some(msg_id) = Self::compute_message_id(msg) {
            let scoped_id = Self::topic_scoped_id(topic, &msg_id);
            self.cache.insert(scoped_id);
            self.record_short_id_for_topic(topic, &msg_id);
            self.cache_payload_for_topic(topic, msg);
        }
    }

    /// Extrae el identificador corto de 32 bytes de un `Hash512` para mensajes `IHave`/`IWant`.
    #[inline]
    pub fn short_id(id: &Hash512) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&id.as_bytes()[..32]);
        out
    }

    fn record_short_id(&mut self, id: &Hash512) {
        self.record_short_id_for_topic(TOPIC_BEACON, id);
    }

    fn record_short_id_for_topic(&mut self, topic: u8, id: &Hash512) {
        let key = (topic, Self::short_id(id));
        if self.seen_short_ids.insert(key) {
            self.seen_short_order.push_back(key);
            if self.seen_short_order.len() > 50_000 {
                if let Some(old) = self.seen_short_order.pop_front() {
                    self.seen_short_ids.remove(&old);
                }
            }
        }
    }

    /// Almacena temporalmente un mensaje de gossip saliente/entrante para responder peticiones `IWant`.
    pub fn cache_payload(&mut self, msg: &NetworkMessage) {
        if let Some(full_id) = Self::compute_message_id(msg) {
            let sid = Self::short_id(&full_id);
            if !self.recent_payloads.contains_key(&sid) {
                if self.recent_payload_order.len() >= MAX_RECENT_PAYLOADS {
                    if let Some(oldest) = self.recent_payload_order.pop_front() {
                        self.recent_payloads.remove(&oldest);
                    }
                }
                self.recent_payload_order.push_back(sid);
                self.recent_payloads.insert(sid, msg.clone());
            }
        }
    }

    /// Recupera un mensaje reciente de la caché GossipSub para responder a un `IWant`.
    pub fn get_cached_payload(&self, short_id: &[u8; 32]) -> Option<NetworkMessage> {
        self.recent_payloads.get(short_id).cloned()
    }

    /// Comprueba si un identificador corto de 32 bytes ya fue procesado en `TOPIC_BEACON` (0).
    pub fn has_seen_short_id(&self, short_id: &[u8; 32]) -> bool {
        self.has_seen_short_id_for_topic(TOPIC_BEACON, short_id)
    }

    /// Comprueba si un identificador corto de 32 bytes ya fue procesado en `topic` (A-02).
    pub fn has_seen_short_id_for_topic(&self, topic: u8, short_id: &[u8; 32]) -> bool {
        self.seen_short_ids.contains(&(topic, *short_id))
    }

    /// Calcula el identificador determinista único de un mensaje de gossip si aplica.
    pub fn compute_message_id(msg: &NetworkMessage) -> Option<Hash512> {
        if let NetworkMessage::TopicEnvelope { topic, payload } = msg {
            return Self::compute_message_id(payload).map(|id| Self::topic_scoped_id(*topic, &id));
        }
        match msg {
            // R2-C05: Incluir bytes completos (con firmas/testigos) para impedir pre-envenenamiento SegWit
            NetworkMessage::GossipTx { tx } => {
                Some(hash512_with_domain(
                    b"ROTS-GOSSIP-TX-WIRE-V2",
                    &StorageCodec::encode_transaction(tx),
                ))
            }
            // ALTA-05: Incluir bytes completos del bloque (cabecera, justify_qc.signatures, testigos TX,
            // equivocations, shard_anchors, incoming_receipts) para impedir pre-envenenamiento gossip
            NetworkMessage::GossipBlock { block } => {
                Some(hash512_with_domain(
                    b"ROTS-GOSSIP-BLOCK-WIRE-V3",
                    &StorageCodec::encode_block(block),
                ))
            }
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
            // R2-C05: Incluir bytes completos de la entrada cifrada (payload + ownership_proofs)
            NetworkMessage::GossipEncryptedTx { entry } => {
                Some(hash512_with_domain(b"ROTS-GOSSIP-ENCTX-WIRE-V2", &entry.to_bytes()))
            }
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
                // ALTA-05: Incluir bytes completos de cabecera (justify_qc.signatures + proposer_signature),
                // coinbase completo con testigos y short_tx_ids
                let hdr_bytes = StorageCodec::encode_header(header);
                let cb_bytes = StorageCodec::encode_transaction(coinbase);
                let mut buf = Vec::with_capacity(
                    8 + hdr_bytes.len() + cb_bytes.len() + 4 + short_tx_ids.len() * 16,
                );
                buf.extend_from_slice(&(hdr_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(&hdr_bytes);
                buf.extend_from_slice(&(cb_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(&cb_bytes);
                buf.extend_from_slice(&(short_tx_ids.len() as u32).to_le_bytes());
                for sid in short_tx_ids {
                    buf.extend_from_slice(sid);
                }
                Some(hash512_with_domain(b"ROTS-COMPACT-BLOCK-V4", &buf))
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
                // M-01: Incluir el digest del TC + serialización completa de `high_qc` (con firmas)
                // para impedir pre-envenenamiento con `high_qc.signatures` corrupto.
                let mut buf = Vec::with_capacity(64 + 128);
                buf.extend_from_slice(timeout_cert.digest().as_bytes());
                if let Some(ref qc) = timeout_cert.high_qc {
                    buf.push(1u8);
                    buf.extend_from_slice(&StorageCodec::encode_qc(qc));
                } else {
                    buf.push(0u8);
                }
                Some(hash512_with_domain(b"ROTS-TIMEOUT-CERT-WIRE-V2", &buf))
            }
            _ => None,
        }
    }

    /// Comprueba si el mensaje es de gossip y si es nuevo (no visto anteriormente).
    /// Si es nuevo, lo almacena en la caché de deduplicación y devuelve `true`.
    pub fn process_inbound(&mut self, msg: &NetworkMessage) -> bool {
        if let Some(msg_id) = Self::compute_message_id(msg) {
            let is_new = self.cache.insert(msg_id);
            if is_new {
                self.record_short_id(&msg_id);
                self.cache_payload(msg);
            }
            is_new
        } else {
            true
        }
    }

    /// Registra un mensaje saliente generado localmente para evitar procesarlo de vuelta si un par lo retransmite.
    pub fn register_outbound(&mut self, msg: &NetworkMessage) {
        if let Some(msg_id) = Self::compute_message_id(msg) {
            self.cache.insert(msg_id);
            self.record_short_id(&msg_id);
            self.cache_payload(msg);
        }
    }
}

#[cfg(test)]
mod topic_isolation_tests {
    use super::*;
    use rots_consensus_types::{ViewNumber, Vote};
    use rots_types::BlockHeight;

    fn dummy_vote_msg(seed: u8) -> NetworkMessage {
        NetworkMessage::GossipVote {
            vote: Vote {
                block_hash: Hash512::from_bytes([seed; 64]),
                view: ViewNumber::new(1),
                height: BlockHeight::new(1),
                voter: Hash512::from_bytes([seed.wrapping_add(1); 64]),
                signature: vec![seed; 32],
            },
        }
    }

    #[test]
    fn test_gossip_topic_isolation_for_shards() {
        let mut engine = GossipEngine::new();
        // Por defecto solo suscrito a Shard 0 (Beacon)
        assert!(engine.is_subscribed(0));
        assert!(!engine.is_subscribed(1));
        assert!(!engine.is_subscribed(2));

        // Suscribir a Shard 1 (el nodo ahora sigue Shard 0 + Shard 1, ignora Shard 2)
        engine.subscribe_topic(1);
        assert_eq!(engine.subscribed_topics_list(), vec![0, 1]);

        let msg_s0 = dummy_vote_msg(0x10);
        let msg_s1 = dummy_vote_msg(0x20);
        let msg_s2 = dummy_vote_msg(0x30);

        let sid0 = GossipEngine::short_id(&GossipEngine::compute_message_id(&msg_s0).unwrap());
        let sid1 = GossipEngine::short_id(&GossipEngine::compute_message_id(&msg_s1).unwrap());
        let sid2 = GossipEngine::short_id(&GossipEngine::compute_message_id(&msg_s2).unwrap());

        // IHave para Shard 0 y Shard 1 son aceptados; Shard 2 es descartado
        assert_eq!(engine.filter_ihave(0, &[sid0]), vec![sid0]);
        assert_eq!(engine.filter_ihave(1, &[sid1]), vec![sid1]);
        assert!(engine.filter_ihave(2, &[sid2]).is_empty());

        // Inbound para Shard 1 aceptado y cacheado por tópico; Shard 2 rechazado
        assert!(engine.process_inbound_for_topic(1, &msg_s1));
        assert!(!engine.process_inbound_for_topic(2, &msg_s2));
        assert_eq!(engine.get_cached_payload_for_topic(1, &sid1), Some(msg_s1));
        assert_eq!(engine.get_cached_payload_for_topic(2, &sid1), None);

        // Nunca se puede desuscribir Shard 0 (Beacon)
        engine.unsubscribe_topic(0);
        assert!(engine.is_subscribed(0));
    }

    #[test]
    fn test_a02_cross_topic_dedup_isolation_and_m01_timeout_cert_id() {
        let mut engine = GossipEngine::new();
        engine.subscribe_topic(1);

        let msg = dummy_vote_msg(0x42);
        // Envenenar Topic 1 con el mismo mensaje NO debe bloquear su recepción posterior en Topic 0
        assert!(engine.process_inbound_for_topic(1, &msg));
        assert!(!engine.process_inbound_for_topic(1, &msg));
        assert!(engine.process_inbound_for_topic(0, &msg));
        assert!(!engine.process_inbound_for_topic(0, &msg));

        // M-01: GossipTimeoutCert con high_qc.signatures alterado debe producir distinto message_id
        let qc_a = rots_consensus_types::QuorumCertificate {
            block_hash: Hash512::from_bytes([0xAA; 64]),
            view: rots_consensus_types::ViewNumber::new(3),
            height: rots_types::BlockHeight::new(3),
            signatures: vec![(Hash512::from_bytes([0x01; 64]), vec![1, 2, 3])],
        };
        let qc_b = rots_consensus_types::QuorumCertificate {
            block_hash: Hash512::from_bytes([0xAA; 64]),
            view: rots_consensus_types::ViewNumber::new(3),
            height: rots_types::BlockHeight::new(3),
            signatures: vec![(Hash512::from_bytes([0x01; 64]), vec![9, 9, 9])],
        };
        let tc_a = NetworkMessage::GossipTimeoutCert {
            timeout_cert: rots_consensus_types::TimeoutCertificate {
                view: rots_consensus_types::ViewNumber::new(4),
                high_qc: Some(qc_a),
                signatures: Vec::new(),
            },
        };
        let tc_b = NetworkMessage::GossipTimeoutCert {
            timeout_cert: rots_consensus_types::TimeoutCertificate {
                view: rots_consensus_types::ViewNumber::new(4),
                high_qc: Some(qc_b),
                signatures: Vec::new(),
            },
        };
        assert_ne!(
            GossipEngine::compute_message_id(&tc_a),
            GossipEngine::compute_message_id(&tc_b)
        );
    }
}
