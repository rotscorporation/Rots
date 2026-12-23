//! Tipos de mensajes del protocolo de red P2P de ROTS.

use rots_consensus_types::{
    Block, BlockHeader, QuorumCertificate, TimeoutCertificate, TimeoutVote, Vote,
};
use rots_crypto_hash::Hash512;
use rots_crypto_threshold::decryption::DecryptionShare;
use rots_mempool::{EncryptedMempoolEntry, InclusionList, SignedInclusionList};
use rots_tx::Transaction;
use rots_types::BlockHeight;

use crate::error::NetworkError;

/// Identificadores numéricos de 1 byte para los tipos de mensaje en la capa de transporte.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    /// Apretón de manos inicial.
    Handshake = 0x01,
    /// Confirmación de apretón de manos.
    HandshakeAck = 0x02,
    /// Mensaje de latido / comprobación de vida.
    Ping = 0x03,
    /// Respuesta a comprobación de vida.
    Pong = 0x04,
    /// Desafío criptográfico enviado durante el handshake para autenticar la identidad del peer.
    HandshakeChallenge = 0x05,
    /// Respuesta firmada al desafío de autenticación del handshake.
    HandshakeChallengeResponse = 0x06,
    /// Difusión (gossip) de transacción no confirmada.
    GossipTx = 0x10,
    /// Difusión (gossip) de propuesta de bloque.
    GossipBlock = 0x11,
    /// Difusión (gossip) de voto BFT emitido por un validador.
    GossipVote = 0x12,
    /// Difusión (gossip) de certificado de quórum (QC).
    GossipQc = 0x13,
    /// Difusión (gossip) de lista de inclusión forzada (crList) anti-censura.
    GossipCrList = 0x14,
    /// Difusión (gossip) de bloque compacto (cabecera + coinbase + IDs cortos de txs).
    GossipCompactBlock = 0x15,
    /// Difusión (gossip) de voto de expiración de vista (TimeoutVote).
    GossipTimeoutVote = 0x16,
    /// Difusión (gossip) de certificado de expiración de vista (TimeoutCertificate).
    GossipTimeoutCert = 0x17,
    /// Difusión (gossip) de lista de inclusión firmada criptográficamente por un validador.
    GossipSignedCrList = 0x18,
    /// Difusión (gossip) de transacción cifrada por umbral para la mempool a ciegas anti-MEV.
    GossipEncryptedTx = 0x19,
    /// Difusión (gossip) de cuota parcial de descifrado por umbral de un validador.
    GossipDecryptionShare = 0x1A,
    /// Petición de sincronización de rango de bloques.
    GetBlocks = 0x20,
    /// Respuesta con lista de bloques solicitados.
    BlocksResponse = 0x21,
    /// Petición de lista de peers activos (PEX descentralizado).
    GetPeers = 0x22,
    /// Respuesta con endpoints de peers conocidos (IP/.onion).
    PeersList = 0x23,
    /// Solicitud de transacciones faltantes para reconstruir un bloque compacto.
    GetBlockTxs = 0x24,
    /// Respuesta con las transacciones solicitadas para un bloque compacto.
    BlockTxsResponse = 0x25,
    /// Solicitud de snapshot de estado UTXO para State Sync tras poda histórica.
    GetStateSnapshot = 0x26,
    /// Respuesta con snapshot de estado UTXO verificado.
    StateSnapshotResponse = 0x27,
    /// Anuncio GossipSub de identificadores disponibles (`IHAVE`).
    IHave = 0x28,
    /// Solicitud GossipSub de mensajes por identificador (`IWANT`).
    IWant = 0x29,
    /// Suscripción GossipSub a tópicos de shard (`0` = Beacon/Global, `1..S-1` = shards).
    SubscribeTopics = 0x2A,
    /// Envoltorio explícito de tópico de shard (`1..=63`) para aislamiento P2P estricto (ALTA-01 / CRIT-01).
    TopicEnvelope = 0x2B,
    /// Fragmento de trama multiplexada anti-HOL (uso interno en `FramedConnection`).
    ChunkedFrame = 0x2F,
}

impl TryFrom<u8> for MessageType {
    type Error = NetworkError;

    fn try_from(val: u8) -> Result<Self, Self::Error> {
        match val {
            0x01 => Ok(Self::Handshake),
            0x02 => Ok(Self::HandshakeAck),
            0x03 => Ok(Self::Ping),
            0x04 => Ok(Self::Pong),
            0x05 => Ok(Self::HandshakeChallenge),
            0x06 => Ok(Self::HandshakeChallengeResponse),
            0x10 => Ok(Self::GossipTx),
            0x11 => Ok(Self::GossipBlock),
            0x12 => Ok(Self::GossipVote),
            0x13 => Ok(Self::GossipQc),
            0x14 => Ok(Self::GossipCrList),
            0x15 => Ok(Self::GossipCompactBlock),
            0x16 => Ok(Self::GossipTimeoutVote),
            0x17 => Ok(Self::GossipTimeoutCert),
            0x18 => Ok(Self::GossipSignedCrList),
            0x19 => Ok(Self::GossipEncryptedTx),
            0x1A => Ok(Self::GossipDecryptionShare),
            0x20 => Ok(Self::GetBlocks),
            0x21 => Ok(Self::BlocksResponse),
            0x22 => Ok(Self::GetPeers),
            0x23 => Ok(Self::PeersList),
            0x24 => Ok(Self::GetBlockTxs),
            0x25 => Ok(Self::BlockTxsResponse),
            0x26 => Ok(Self::GetStateSnapshot),
            0x27 => Ok(Self::StateSnapshotResponse),
            0x28 => Ok(Self::IHave),
            0x29 => Ok(Self::IWant),
            0x2A => Ok(Self::SubscribeTopics),
            0x2B => Ok(Self::TopicEnvelope),
            0x2F => Ok(Self::ChunkedFrame),
            other => Err(NetworkError::UnknownMessageType(other)),
        }
    }
}

/// Mensaje de red de alto nivel procesado por el protocolo P2P.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkMessage {
    /// Saludo inicial para negociar versión, altura y compatibilidad de cadena.
    Handshake {
        version: u32,
        listen_port: u16,
        genesis_hash: Hash512,
        best_height: BlockHeight,
    },
    /// Respuesta al handshake aceptando o rechazando la sesión.
    HandshakeAck {
        success: bool,
        message: String,
    },
    /// Comprobación de latido con un nonce aleatorio.
    Ping {
        nonce: u64,
    },
    /// Respuesta al latido devolviendo el mismo nonce.
    Pong {
        nonce: u64,
    },
    /// Transacción individual transmitida mediante gossip.
    GossipTx {
        tx: Transaction,
    },
    /// Propuesta de bloque transmitida mediante gossip.
    GossipBlock {
        block: Box<Block>,
    },
    /// Voto de consenso emitido por un validador.
    GossipVote {
        vote: Vote,
    },
    /// Certificado de quórum (QC) generado tras acumular supermayoría.
    GossipQc {
        qc: QuorumCertificate,
    },
    /// Lista de inclusión obligatoria para forzar al proponente a no censurar.
    GossipCrList {
        cr_list: InclusionList,
    },
    /// Lista de inclusión firmada criptográficamente por un validador del comité activo.
    GossipSignedCrList {
        signed_cr_list: SignedInclusionList,
    },
    /// Transacción cifrada por umbral para la mempool a ciegas anti-MEV.
    GossipEncryptedTx {
        entry: Box<EncryptedMempoolEntry>,
    },
    /// Cuota parcial de descifrado por umbral emitida por un validador para `blind_id`.
    GossipDecryptionShare {
        blind_id: Hash512,
        share: DecryptionShare,
    },
    /// Propuesta de bloque compacto (cabecera + coinbase + IDs cortos de 16 bytes) para ahorrar ancho de banda.
    GossipCompactBlock {
        header: Box<BlockHeader>,
        coinbase: Box<Transaction>,
        short_tx_ids: Vec<[u8; 16]>,
    },
    /// Petición de descarga de bloques consecutivos para sincronización.
    GetBlocks {
        start_height: BlockHeight,
        count: u32,
    },
    /// Lote de bloques enviados en respuesta a `GetBlocks`.
    BlocksResponse {
        blocks: Vec<Block>,
    },
    /// Petición de intercambio descentralizado de peers (PEX).
    GetPeers,
    /// Respuesta con lista de endpoints conocidos (IP o `.onion:puerto`).
    PeersList {
        peers: Vec<String>,
    },
    /// Solicitud de transacciones faltantes para completar un bloque compacto.
    GetBlockTxs {
        block_hash: Hash512,
        missing_indices: Vec<u32>,
    },
    /// Respuesta con transacciones faltantes indexadas para un bloque compacto.
    BlockTxsResponse {
        block_hash: Hash512,
        transactions: Vec<(u32, Transaction)>,
    },
    /// Voto de expiración de vista (View-Change).
    GossipTimeoutVote {
        timeout_vote: TimeoutVote,
    },
    /// Certificado de expiración de vista (TimeoutCertificate).
    GossipTimeoutCert {
        timeout_cert: TimeoutCertificate,
    },
    /// Petición de snapshot de estado UTXO para State Sync.
    GetStateSnapshot,
    /// Respuesta con snapshot serializado del estado UTXO autenticado por par 2-Chain (cabecera H + QC + cabecera H+1 + child_QC).
    StateSnapshotResponse {
        height: BlockHeight,
        state_root: Hash512,
        snapshot_bytes: Vec<u8>,
        header: Option<Box<BlockHeader>>,
        quorum_cert: Option<QuorumCertificate>,
        child_header: Option<Box<BlockHeader>>,
        child_qc: Option<QuorumCertificate>,
    },
    /// Desafío criptográfico enviado durante el handshake para autenticar la identidad del peer.
    HandshakeChallenge {
        /// Nonce aleatorio de 32 bytes.
        nonce: Vec<u8>,
    },
    /// Respuesta firmada al desafío de autenticación del handshake.
    HandshakeChallengeResponse {
        /// Firma PQC sobre BLAKE3("rots_peer_auth:" || nonce || validator_id).
        signature: Vec<u8>,
        /// Clave pública PQC completa del validador (para verificación).
        public_key: Vec<u8>,
        /// ID del validador (hash BLAKE3-512 de su clave pública).
        validator_id: Vec<u8>,
    },
    /// Anuncio GossipSub de mensajes disponibles por prefijo de 32 bytes (anti-saturación Tor).
    /// `topic`: `0` = Beacon/Global, `1..S-1` = shard asignado.
    IHave {
        topic: u8,
        ids: Vec<[u8; 32]>,
    },
    /// Solicitud GossipSub de mensajes faltantes por prefijo de 32 bytes en `topic`.
    IWant {
        topic: u8,
        ids: Vec<[u8; 32]>,
    },
    /// Declaración de suscripción a tópicos de shard (`0` siempre implícito + shards asignados)
    /// para aislamiento de ancho de banda sobre Tor/I2P.
    SubscribeTopics {
        topics: Vec<u8>,
    },
    /// Mensaje de protocolo encapsulado con etiqueta explícita de tópico de shard (`1..=63`).
    TopicEnvelope {
        topic: u8,
        payload: Box<NetworkMessage>,
    },
}

/// Prioridad de cola de salida por peer para evitar Head-of-Line blocking y desconexiones en Tor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MessagePriority {
    /// Mensajes críticos de consenso y control (nunca bloqueados por tráfico bulk).
    Critical,
    /// Bloques compactos, peticiones de TXs faltantes, crLists y PEX.
    Normal,
    /// Transacciones completas, bloques completos y sincronización histórica/snapshots.
    Bulk,
}

impl NetworkMessage {
    /// Obtiene el tipo de mensaje de red asociado.
    pub fn message_type(&self) -> MessageType {
        match self {
            Self::Handshake { .. } => MessageType::Handshake,
            Self::HandshakeAck { .. } => MessageType::HandshakeAck,
            Self::Ping { .. } => MessageType::Ping,
            Self::Pong { .. } => MessageType::Pong,
            Self::GossipTx { .. } => MessageType::GossipTx,
            Self::GossipBlock { .. } => MessageType::GossipBlock,
            Self::GossipVote { .. } => MessageType::GossipVote,
            Self::GossipQc { .. } => MessageType::GossipQc,
            Self::GossipCrList { .. } => MessageType::GossipCrList,
            Self::GossipSignedCrList { .. } => MessageType::GossipSignedCrList,
            Self::GossipEncryptedTx { .. } => MessageType::GossipEncryptedTx,
            Self::GossipDecryptionShare { .. } => MessageType::GossipDecryptionShare,
            Self::GossipCompactBlock { .. } => MessageType::GossipCompactBlock,
            Self::GetBlocks { .. } => MessageType::GetBlocks,
            Self::BlocksResponse { .. } => MessageType::BlocksResponse,
            Self::GetPeers => MessageType::GetPeers,
            Self::PeersList { .. } => MessageType::PeersList,
            Self::GetBlockTxs { .. } => MessageType::GetBlockTxs,
            Self::BlockTxsResponse { .. } => MessageType::BlockTxsResponse,
            Self::GossipTimeoutVote { .. } => MessageType::GossipTimeoutVote,
            Self::GossipTimeoutCert { .. } => MessageType::GossipTimeoutCert,
            Self::GetStateSnapshot => MessageType::GetStateSnapshot,
            Self::StateSnapshotResponse { .. } => MessageType::StateSnapshotResponse,
            Self::HandshakeChallenge { .. } => MessageType::HandshakeChallenge,
            Self::HandshakeChallengeResponse { .. } => MessageType::HandshakeChallengeResponse,
            Self::IHave { .. } => MessageType::IHave,
            Self::IWant { .. } => MessageType::IWant,
            Self::SubscribeTopics { .. } => MessageType::SubscribeTopics,
            Self::TopicEnvelope { .. } => MessageType::TopicEnvelope,
        }
    }

    /// Clasifica el mensaje en la cola de prioridad correspondiente (`Critical`, `Normal` o `Bulk`).
    pub fn priority(&self) -> MessagePriority {
        match self {
            Self::Handshake { .. }
            | Self::HandshakeAck { .. }
            | Self::HandshakeChallenge { .. }
            | Self::HandshakeChallengeResponse { .. }
            | Self::Ping { .. }
            | Self::Pong { .. }
            | Self::GossipVote { .. }
            | Self::GossipQc { .. }
            | Self::GossipTimeoutVote { .. }
            | Self::GossipTimeoutCert { .. }
            | Self::SubscribeTopics { .. } => MessagePriority::Critical,

            Self::IHave { .. }
            | Self::IWant { .. }
            | Self::GossipCompactBlock { .. }
            | Self::GetBlockTxs { .. }
            | Self::GossipCrList { .. }
            | Self::GossipSignedCrList { .. }
            | Self::GossipDecryptionShare { .. }
            | Self::GetPeers
            | Self::PeersList { .. } => MessagePriority::Normal,

            Self::GossipTx { .. }
            | Self::GossipEncryptedTx { .. }
            | Self::GossipBlock { .. }
            | Self::BlockTxsResponse { .. }
            | Self::GetBlocks { .. }
            | Self::BlocksResponse { .. }
            | Self::GetStateSnapshot
            | Self::StateSnapshotResponse { .. } => MessagePriority::Bulk,

            Self::TopicEnvelope { payload, .. } => payload.priority(),
        }
    }
}
