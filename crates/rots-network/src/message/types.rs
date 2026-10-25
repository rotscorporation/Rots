//! Tipos de mensajes del protocolo de red P2P de ROTS.

use rots_consensus_types::{Block, QuorumCertificate, Vote};
use rots_crypto_hash::Hash512;
use rots_mempool::InclusionList;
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
    /// Petición de sincronización de rango de bloques.
    GetBlocks = 0x20,
    /// Respuesta con lista de bloques solicitados.
    BlocksResponse = 0x21,
}

impl TryFrom<u8> for MessageType {
    type Error = NetworkError;

    fn try_from(val: u8) -> Result<Self, Self::Error> {
        match val {
            0x01 => Ok(Self::Handshake),
            0x02 => Ok(Self::HandshakeAck),
            0x03 => Ok(Self::Ping),
            0x04 => Ok(Self::Pong),
            0x10 => Ok(Self::GossipTx),
            0x11 => Ok(Self::GossipBlock),
            0x12 => Ok(Self::GossipVote),
            0x13 => Ok(Self::GossipQc),
            0x14 => Ok(Self::GossipCrList),
            0x20 => Ok(Self::GetBlocks),
            0x21 => Ok(Self::BlocksResponse),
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
    /// Petición de descarga de bloques consecutivos para sincronización.
    GetBlocks {
        start_height: BlockHeight,
        count: u32,
    },
    /// Lote de bloques enviados en respuesta a `GetBlocks`.
    BlocksResponse {
        blocks: Vec<Block>,
    },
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
            Self::GetBlocks { .. } => MessageType::GetBlocks,
            Self::BlocksResponse { .. } => MessageType::BlocksResponse,
        }
    }
}
