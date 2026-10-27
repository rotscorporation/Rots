//! Serialización y deserialización binaria determinista para `NetworkMessage`.

use rots_consensus_types::{ViewNumber, Vote};
use rots_crypto_hash::Hash512;
use rots_mempool::InclusionList;
use rots_storage::StorageCodec;
use rots_types::BlockHeight;

use super::types::{MessageType, NetworkMessage};
use crate::error::NetworkError;

/// Serializador y deserializador canónico de mensajes de red.
pub struct MessageCodec;

impl MessageCodec {
    /// Serializa un mensaje de red a su carga útil binaria.
    pub fn encode(msg: &NetworkMessage) -> Vec<u8> {
        let mut buf = Vec::new();
        match msg {
            NetworkMessage::Handshake {
                version,
                listen_port,
                genesis_hash,
                best_height,
            } => {
                buf.extend_from_slice(&version.to_le_bytes());
                buf.extend_from_slice(&listen_port.to_le_bytes());
                buf.extend_from_slice(genesis_hash.as_bytes());
                buf.extend_from_slice(&best_height.as_u64().to_le_bytes());
            }
            NetworkMessage::HandshakeAck { success, message } => {
                buf.push(if *success { 1 } else { 0 });
                let msg_bytes = message.as_bytes();
                buf.extend_from_slice(&(msg_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(msg_bytes);
            }
            NetworkMessage::Ping { nonce } => {
                buf.extend_from_slice(&nonce.to_le_bytes());
            }
            NetworkMessage::Pong { nonce } => {
                buf.extend_from_slice(&nonce.to_le_bytes());
            }
            NetworkMessage::GossipTx { tx } => {
                let tx_bytes = tx.to_bytes_with_witness();
                buf.extend_from_slice(&tx_bytes);
            }
            NetworkMessage::GossipBlock { block } => {
                let block_bytes = StorageCodec::encode_block(block);
                buf.extend_from_slice(&block_bytes);
            }
            NetworkMessage::GossipVote { vote } => {
                buf.extend_from_slice(vote.block_hash.as_bytes());
                buf.extend_from_slice(&vote.view.as_u64().to_le_bytes());
                buf.extend_from_slice(&vote.height.as_u64().to_le_bytes());
                buf.extend_from_slice(vote.voter.as_bytes());
                buf.extend_from_slice(&(vote.signature.len() as u32).to_le_bytes());
                buf.extend_from_slice(&vote.signature);
            }
            NetworkMessage::GossipQc { qc } => {
                let qc_bytes = StorageCodec::encode_qc(qc);
                buf.extend_from_slice(&qc_bytes);
            }
            NetworkMessage::GossipCrList { cr_list } => {
                buf.extend_from_slice(&(cr_list.required_transactions.len() as u32).to_le_bytes());
                for tx in &cr_list.required_transactions {
                    let tx_bytes = tx.to_bytes_with_witness();
                    buf.extend_from_slice(&(tx_bytes.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&tx_bytes);
                }
            }
            NetworkMessage::GetBlocks { start_height, count } => {
                buf.extend_from_slice(&start_height.as_u64().to_le_bytes());
                buf.extend_from_slice(&count.to_le_bytes());
            }
            NetworkMessage::BlocksResponse { blocks } => {
                buf.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
                for block in blocks {
                    let b_bytes = StorageCodec::encode_block(block);
                    buf.extend_from_slice(&(b_bytes.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&b_bytes);
                }
            }
        }
        buf
    }

    /// Deserializa una carga útil binaria en un `NetworkMessage` según el `MessageType`.
    pub fn decode(msg_type: MessageType, payload: &[u8]) -> Result<NetworkMessage, NetworkError> {
        match msg_type {
            MessageType::Handshake => {
                if payload.len() < 4 + 2 + 64 + 8 {
                    return Err(NetworkError::Serialization("Handshake truncado".into()));
                }
                let version = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                let listen_port = u16::from_le_bytes(payload[4..6].try_into().unwrap());
                let genesis_hash = Hash512::try_from_slice(&payload[6..70])
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                let best_height = BlockHeight::new(u64::from_le_bytes(payload[70..78].try_into().unwrap()));

                Ok(NetworkMessage::Handshake {
                    version,
                    listen_port,
                    genesis_hash,
                    best_height,
                })
            }
            MessageType::HandshakeAck => {
                if payload.len() < 1 + 4 {
                    return Err(NetworkError::Serialization("HandshakeAck truncado".into()));
                }
                let success = payload[0] == 1;
                let msg_len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
                if payload.len() < 5 + msg_len {
                    return Err(NetworkError::Serialization("Mensaje de HandshakeAck truncado".into()));
                }
                let message = String::from_utf8(payload[5..5 + msg_len].to_vec())
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;

                Ok(NetworkMessage::HandshakeAck { success, message })
            }
            MessageType::Ping => {
                if payload.len() < 8 {
                    return Err(NetworkError::Serialization("Ping truncado".into()));
                }
                let nonce = u64::from_le_bytes(payload[0..8].try_into().unwrap());
                Ok(NetworkMessage::Ping { nonce })
            }
            MessageType::Pong => {
                if payload.len() < 8 {
                    return Err(NetworkError::Serialization("Pong truncado".into()));
                }
                let nonce = u64::from_le_bytes(payload[0..8].try_into().unwrap());
                Ok(NetworkMessage::Pong { nonce })
            }
            MessageType::GossipTx => {
                let (tx, _) = StorageCodec::decode_transaction(payload)
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                Ok(NetworkMessage::GossipTx { tx })
            }
            MessageType::GossipBlock => {
                let block = StorageCodec::decode_block(payload)
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                Ok(NetworkMessage::GossipBlock { block: Box::new(block) })
            }
            MessageType::GossipVote => {
                if payload.len() < 64 + 8 + 8 + 64 + 4 {
                    return Err(NetworkError::Serialization("GossipVote truncado".into()));
                }
                let mut offset = 0;
                let block_hash = Hash512::try_from_slice(&payload[offset..offset + 64])
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                offset += 64;

                let view = ViewNumber::new(u64::from_le_bytes(payload[offset..offset + 8].try_into().unwrap()));
                offset += 8;

                let height = BlockHeight::new(u64::from_le_bytes(payload[offset..offset + 8].try_into().unwrap()));
                offset += 8;

                let voter = Hash512::try_from_slice(&payload[offset..offset + 64])
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                offset += 64;

                let sig_len = u32::from_le_bytes(payload[offset..offset + 4].try_into().unwrap()) as usize;
                offset += 4;

                if payload.len() < offset + sig_len {
                    return Err(NetworkError::Serialization("Firma de GossipVote truncada".into()));
                }
                let signature = payload[offset..offset + sig_len].to_vec();

                Ok(NetworkMessage::GossipVote {
                    vote: Vote {
                        block_hash,
                        view,
                        height,
                        voter,
                        signature,
                    },
                })
            }
            MessageType::GossipQc => {
                let qc = StorageCodec::decode_qc(payload)
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                Ok(NetworkMessage::GossipQc { qc })
            }
            MessageType::GossipCrList => {
                if payload.len() < 4 {
                    return Err(NetworkError::Serialization("GossipCrList truncado".into()));
                }
                let count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                let mut offset = 4;
                let max_possible = (payload.len().saturating_sub(offset)) / 4;
                if count > max_possible || count > 20_000 {
                    return Err(NetworkError::Serialization(
                        "Conteo inválido de transacciones en GossipCrList excede tamaño físico".into(),
                    ));
                }
                let mut required_transactions = Vec::with_capacity(count.min(512));

                for _ in 0..count {
                    if payload.len() < offset + 4 {
                        return Err(NetworkError::Serialization("Longitud de transacción en crList truncada".into()));
                    }
                    let tx_len = u32::from_le_bytes(payload[offset..offset + 4].try_into().unwrap()) as usize;
                    offset += 4;

                    if payload.len() < offset + tx_len {
                        return Err(NetworkError::Serialization("Cuerpo de transacción en crList truncado".into()));
                    }
                    let (tx, _) = StorageCodec::decode_transaction(&payload[offset..offset + tx_len])
                        .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                    offset += tx_len;
                    required_transactions.push(tx);
                }

                Ok(NetworkMessage::GossipCrList {
                    cr_list: InclusionList::new(required_transactions),
                })
            }
            MessageType::GetBlocks => {
                if payload.len() < 8 + 4 {
                    return Err(NetworkError::Serialization("GetBlocks truncado".into()));
                }
                let start_height = BlockHeight::new(u64::from_le_bytes(payload[0..8].try_into().unwrap()));
                let count = u32::from_le_bytes(payload[8..12].try_into().unwrap());
                Ok(NetworkMessage::GetBlocks { start_height, count })
            }
            MessageType::BlocksResponse => {
                if payload.len() < 4 {
                    return Err(NetworkError::Serialization("BlocksResponse truncado".into()));
                }
                let count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                let mut offset = 4;
                let max_possible = (payload.len().saturating_sub(offset)) / 4;
                if count > max_possible || count > 5_000 {
                    return Err(NetworkError::Serialization(
                        "Conteo inválido de bloques en BlocksResponse excede tamaño físico".into(),
                    ));
                }
                let mut blocks = Vec::with_capacity(count.min(256));

                for _ in 0..count {
                    if payload.len() < offset + 4 {
                        return Err(NetworkError::Serialization("Longitud de bloque truncada en BlocksResponse".into()));
                    }
                    let block_len = u32::from_le_bytes(payload[offset..offset + 4].try_into().unwrap()) as usize;
                    offset += 4;

                    if payload.len() < offset + block_len {
                        return Err(NetworkError::Serialization("Cuerpo de bloque truncado en BlocksResponse".into()));
                    }
                    let block = StorageCodec::decode_block(&payload[offset..offset + block_len])
                        .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                    offset += block_len;
                    blocks.push(block);
                }

                Ok(NetworkMessage::BlocksResponse { blocks })
            }
        }
    }
}
