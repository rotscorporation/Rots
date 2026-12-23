//! Serialización y deserialización binaria determinista para `NetworkMessage`.

use rots_consensus_types::{TimeoutCertificate, TimeoutVote, ViewNumber, Vote};
use rots_crypto_hash::Hash512;
use rots_crypto_threshold::decryption::DecryptionShare;
use rots_mempool::{EncryptedMempoolEntry, InclusionList, SignedInclusionList};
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
            NetworkMessage::GossipSignedCrList { signed_cr_list } => {
                buf.extend_from_slice(&signed_cr_list.to_bytes());
            }
            NetworkMessage::GossipEncryptedTx { entry } => {
                buf.extend_from_slice(&entry.to_bytes());
            }
            NetworkMessage::GossipDecryptionShare { blind_id, share } => {
                buf.extend_from_slice(blind_id.as_bytes());
                buf.extend_from_slice(&share.to_bytes());
            }
            NetworkMessage::GossipCompactBlock {
                header,
                coinbase,
                short_tx_ids,
            } => {
                let hdr_bytes = StorageCodec::encode_header(header);
                buf.extend_from_slice(&(hdr_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(&hdr_bytes);

                let cb_bytes = coinbase.to_bytes_with_witness();
                buf.extend_from_slice(&(cb_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(&cb_bytes);

                buf.extend_from_slice(&(short_tx_ids.len() as u32).to_le_bytes());
                for short_id in short_tx_ids {
                    buf.extend_from_slice(short_id);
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
            NetworkMessage::GetPeers => {}
            NetworkMessage::PeersList { peers } => {
                let capped = peers.len().min(64);
                buf.extend_from_slice(&(capped as u32).to_le_bytes());
                for ep in peers.iter().take(capped) {
                    let ep_bytes = ep.as_bytes();
                    buf.extend_from_slice(&(ep_bytes.len() as u32).to_le_bytes());
                    buf.extend_from_slice(ep_bytes);
                }
            }
            NetworkMessage::GetBlockTxs {
                block_hash,
                missing_indices,
            } => {
                buf.extend_from_slice(block_hash.as_bytes());
                buf.extend_from_slice(&(missing_indices.len() as u32).to_le_bytes());
                for idx in missing_indices {
                    buf.extend_from_slice(&idx.to_le_bytes());
                }
            }
            NetworkMessage::BlockTxsResponse {
                block_hash,
                transactions,
            } => {
                buf.extend_from_slice(block_hash.as_bytes());
                buf.extend_from_slice(&(transactions.len() as u32).to_le_bytes());
                for (idx, tx) in transactions {
                    buf.extend_from_slice(&idx.to_le_bytes());
                    let tx_bytes = tx.to_bytes_with_witness();
                    buf.extend_from_slice(&(tx_bytes.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&tx_bytes);
                }
            }
            NetworkMessage::HandshakeChallenge { nonce } => {
                buf.extend_from_slice(&(nonce.len() as u32).to_le_bytes());
                buf.extend_from_slice(nonce);
            }
            NetworkMessage::HandshakeChallengeResponse { signature, public_key, validator_id } => {
                buf.extend_from_slice(&(signature.len() as u32).to_le_bytes());
                buf.extend_from_slice(signature);
                buf.extend_from_slice(&(public_key.len() as u32).to_le_bytes());
                buf.extend_from_slice(public_key);
                buf.extend_from_slice(&(validator_id.len() as u32).to_le_bytes());
                buf.extend_from_slice(validator_id);
            }
            NetworkMessage::GossipTimeoutVote { timeout_vote } => {
                buf.extend_from_slice(&timeout_vote.view.as_u64().to_le_bytes());
                buf.extend_from_slice(timeout_vote.voter_id.as_bytes());
                buf.extend_from_slice(&timeout_vote.high_qc_view.as_u64().to_le_bytes());
                buf.extend_from_slice(&(timeout_vote.signature.len() as u32).to_le_bytes());
                buf.extend_from_slice(&timeout_vote.signature);
            }
            NetworkMessage::GossipTimeoutCert { timeout_cert } => {
                buf.extend_from_slice(&timeout_cert.view.as_u64().to_le_bytes());
                buf.extend_from_slice(&(timeout_cert.signatures.len() as u32).to_le_bytes());
                for (voter_id, high_qc_view, sig) in &timeout_cert.signatures {
                    buf.extend_from_slice(voter_id.as_bytes());
                    buf.extend_from_slice(&high_qc_view.as_u64().to_le_bytes());
                    buf.extend_from_slice(&(sig.len() as u32).to_le_bytes());
                    buf.extend_from_slice(sig);
                }
                if let Some(ref qc) = timeout_cert.high_qc {
                    let qc_bytes = StorageCodec::encode_qc(qc);
                    buf.push(1u8);
                    buf.extend_from_slice(&(qc_bytes.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&qc_bytes);
                } else {
                    buf.push(0u8);
                }
            }
            NetworkMessage::GetStateSnapshot => {}
            NetworkMessage::StateSnapshotResponse {
                height,
                state_root,
                snapshot_bytes,
                header,
                quorum_cert,
                child_header,
                child_qc,
            } => {
                buf.extend_from_slice(&height.as_u64().to_le_bytes());
                buf.extend_from_slice(state_root.as_bytes());
                buf.extend_from_slice(&(snapshot_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(snapshot_bytes);
                if let (Some(hdr), Some(qc), Some(child_hdr), Some(c_qc)) =
                    (header, quorum_cert, child_header, child_qc)
                {
                    let hdr_bytes = StorageCodec::encode_header(hdr);
                    let qc_bytes = StorageCodec::encode_qc(qc);
                    let child_hdr_bytes = StorageCodec::encode_header(child_hdr);
                    let child_qc_bytes = StorageCodec::encode_qc(c_qc);
                    buf.push(2u8);
                    buf.extend_from_slice(&(hdr_bytes.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&hdr_bytes);
                    buf.extend_from_slice(&(qc_bytes.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&qc_bytes);
                    buf.extend_from_slice(&(child_hdr_bytes.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&child_hdr_bytes);
                    buf.extend_from_slice(&(child_qc_bytes.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&child_qc_bytes);
                } else if let (Some(hdr), Some(qc)) = (header, quorum_cert) {
                    let hdr_bytes = StorageCodec::encode_header(hdr);
                    let qc_bytes = StorageCodec::encode_qc(qc);
                    buf.push(1u8);
                    buf.extend_from_slice(&(hdr_bytes.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&hdr_bytes);
                    buf.extend_from_slice(&(qc_bytes.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&qc_bytes);
                } else {
                    buf.push(0u8);
                }
            }
            NetworkMessage::IHave { topic, ids } | NetworkMessage::IWant { topic, ids } => {
                buf.push(*topic);
                let count = ids.len().min(128) as u32;
                buf.extend_from_slice(&count.to_le_bytes());
                for id in ids.iter().take(128) {
                    buf.extend_from_slice(id);
                }
            }
            NetworkMessage::SubscribeTopics { topics } => {
                let count = topics.len().min(64) as u8;
                buf.push(count);
                buf.extend_from_slice(&topics[..count as usize]);
            }
            NetworkMessage::TopicEnvelope { topic, payload } => {
                buf.push(*topic);
                buf.push(payload.message_type() as u8);
                buf.extend_from_slice(&Self::encode(payload));
            }
        }
        buf
    }

    /// Deserializa una carga útil binaria en un `NetworkMessage` según el `MessageType`.
    pub fn decode(msg_type: MessageType, payload: &[u8]) -> Result<NetworkMessage, NetworkError> {
        match msg_type {
            MessageType::Handshake => {
                if payload.len() != 4 + 2 + 64 + 8 {
                    return Err(NetworkError::Serialization("Longitud inválida en Handshake".into()));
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
                let success = match payload[0] {
                    0 => false,
                    1 => true,
                    other => {
                        return Err(NetworkError::Serialization(format!(
                            "Tag booleano inválido en HandshakeAck: {other}"
                        )));
                    }
                };
                let msg_len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
                if msg_len > 1024 {
                    return Err(NetworkError::Serialization(
                        "Mensaje en HandshakeAck excede 1024 bytes".into(),
                    ));
                }
                let msg_end = 5usize
                    .checked_add(msg_len)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en HandshakeAck".into()))?;
                if payload.len() != msg_end {
                    return Err(NetworkError::Serialization("Longitud inválida en HandshakeAck".into()));
                }
                let message = String::from_utf8(payload[5..msg_end].to_vec())
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;

                Ok(NetworkMessage::HandshakeAck { success, message })
            }
            MessageType::Ping => {
                if payload.len() != 8 {
                    return Err(NetworkError::Serialization("Longitud inválida en Ping".into()));
                }
                let nonce = u64::from_le_bytes(payload[0..8].try_into().unwrap());
                Ok(NetworkMessage::Ping { nonce })
            }
            MessageType::Pong => {
                if payload.len() != 8 {
                    return Err(NetworkError::Serialization("Longitud inválida en Pong".into()));
                }
                let nonce = u64::from_le_bytes(payload[0..8].try_into().unwrap());
                Ok(NetworkMessage::Pong { nonce })
            }
            MessageType::GossipTx => {
                let (tx, consumed) = StorageCodec::decode_transaction(payload)
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                if consumed != payload.len() {
                    return Err(NetworkError::Serialization("Bytes excedentes en GossipTx".into()));
                }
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

                let sig_end = offset
                    .checked_add(sig_len)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en firma de GossipVote".into()))?;
                if sig_len > 16_384 || payload.len() != sig_end {
                    return Err(NetworkError::Serialization("Firma de GossipVote truncada o con bytes residuales".into()));
                }
                let signature = payload[offset..sig_end].to_vec();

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
                    let len_end = offset
                        .checked_add(4)
                        .ok_or_else(|| NetworkError::Serialization("Desbordamiento en GossipCrList".into()))?;
                    if payload.len() < len_end {
                        return Err(NetworkError::Serialization("Longitud de transacción en crList truncada".into()));
                    }
                    let tx_len = u32::from_le_bytes(payload[offset..len_end].try_into().unwrap()) as usize;
                    offset = len_end;

                    let tx_end = offset
                        .checked_add(tx_len)
                        .ok_or_else(|| NetworkError::Serialization("Desbordamiento en tx de GossipCrList".into()))?;
                    if payload.len() < tx_end {
                        return Err(NetworkError::Serialization("Cuerpo de transacción en crList truncado".into()));
                    }
                    let (tx, consumed) = StorageCodec::decode_transaction(&payload[offset..tx_end])
                        .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                    if consumed != tx_len {
                        return Err(NetworkError::Serialization(
                            "Longitud declarada de transacción en crList no coincide con bytes consumidos".into(),
                        ));
                    }
                    offset = tx_end;
                    required_transactions.push(tx);
                }

                if offset != payload.len() {
                    return Err(NetworkError::Serialization("Bytes residuales en GossipCrList".into()));
                }
                Ok(NetworkMessage::GossipCrList {
                    cr_list: InclusionList::new(required_transactions),
                })
            }
            MessageType::GossipSignedCrList => {
                let signed_cr_list = SignedInclusionList::from_bytes(payload)
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                Ok(NetworkMessage::GossipSignedCrList { signed_cr_list })
            }
            MessageType::GossipEncryptedTx => {
                let entry = EncryptedMempoolEntry::from_bytes(payload)
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                Ok(NetworkMessage::GossipEncryptedTx {
                    entry: Box::new(entry),
                })
            }
            MessageType::GossipDecryptionShare => {
                if payload.len() != 64 + 68 {
                    return Err(NetworkError::Serialization(
                        "Longitud inválida en GossipDecryptionShare".into(),
                    ));
                }
                let blind_id = Hash512::try_from_slice(&payload[0..64])
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                let share = DecryptionShare::from_bytes(&payload[64..])
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                Ok(NetworkMessage::GossipDecryptionShare { blind_id, share })
            }
            MessageType::GetBlocks => {
                if payload.len() != 8 + 4 {
                    return Err(NetworkError::Serialization("Longitud inválida en GetBlocks".into()));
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
                // AUD6-A04: Acotar peso expandido global (anti-amplificación PKD1 acumulada en lote)
                const MAX_BLOCKS_RESPONSE_EXPANDED_BYTES: usize = crate::codec::frame::MAX_FRAME_PAYLOAD_SIZE;
                let mut total_expanded_bytes: usize = 0;

                for _ in 0..count {
                    let len_end = offset
                        .checked_add(4)
                        .ok_or_else(|| NetworkError::Serialization("Desbordamiento en BlocksResponse".into()))?;
                    if payload.len() < len_end {
                        return Err(NetworkError::Serialization("Longitud de bloque truncada en BlocksResponse".into()));
                    }
                    let block_len = u32::from_le_bytes(payload[offset..len_end].try_into().unwrap()) as usize;
                    offset = len_end;

                    let block_end = offset
                        .checked_add(block_len)
                        .ok_or_else(|| NetworkError::Serialization("Desbordamiento en bloque de BlocksResponse".into()))?;
                    if payload.len() < block_end {
                        return Err(NetworkError::Serialization("Cuerpo de bloque truncado en BlocksResponse".into()));
                    }
                    let block = StorageCodec::decode_block(&payload[offset..block_end])
                        .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                    let block_expanded = block
                        .transactions
                        .iter()
                        .map(|tx| tx.size_bytes())
                        .fold(0usize, usize::saturating_add)
                        .max(block_len);
                    total_expanded_bytes = total_expanded_bytes.saturating_add(block_expanded);
                    if total_expanded_bytes > MAX_BLOCKS_RESPONSE_EXPANDED_BYTES {
                        return Err(NetworkError::FrameTooLarge {
                            size: total_expanded_bytes,
                            max: MAX_BLOCKS_RESPONSE_EXPANDED_BYTES,
                        });
                    }
                    offset = block_end;
                    blocks.push(block);
                }

                if offset != payload.len() {
                    return Err(NetworkError::Serialization("Bytes residuales en BlocksResponse".into()));
                }
                Ok(NetworkMessage::BlocksResponse { blocks })
            }
            MessageType::HandshakeChallenge => {
                if payload.len() < 4 {
                    return Err(NetworkError::Serialization("HandshakeChallenge truncado".into()));
                }
                let len = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                let end = 4usize
                    .checked_add(len)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en HandshakeChallenge".into()))?;
                if len > 1024 || payload.len() != end {
                    return Err(NetworkError::Serialization("Nonce de HandshakeChallenge inválido o residual".into()));
                }
                let nonce = payload[4..end].to_vec();
                Ok(NetworkMessage::HandshakeChallenge { nonce })
            }
            MessageType::HandshakeChallengeResponse => {
                let mut offset = 0;
                if payload.len() < 4 {
                    return Err(NetworkError::Serialization("HandshakeChallengeResponse truncado".into()));
                }
                let sig_len = u32::from_le_bytes(payload[offset..offset + 4].try_into().unwrap()) as usize;
                offset += 4;
                if sig_len == 0 || sig_len > 8_192 {
                    return Err(NetworkError::Serialization(
                        "Longitud de firma fuera de límites seguros en HandshakeChallengeResponse".into(),
                    ));
                }
                let sig_end = offset
                    .checked_add(sig_len)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en firma de HandshakeChallengeResponse".into()))?;
                if payload.len() < sig_end {
                    return Err(NetworkError::Serialization("Firma de HandshakeChallengeResponse truncada".into()));
                }
                let signature = payload[offset..sig_end].to_vec();
                offset = sig_end;

                let pk_len_end = offset
                    .checked_add(4)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en cabecera pk de HandshakeChallengeResponse".into()))?;
                if payload.len() < pk_len_end {
                    return Err(NetworkError::Serialization("Clave pública de HandshakeChallengeResponse truncada".into()));
                }
                let pk_len = u32::from_le_bytes(payload[offset..pk_len_end].try_into().unwrap()) as usize;
                offset = pk_len_end;
                if pk_len == 0 || pk_len > 4_096 {
                    return Err(NetworkError::Serialization(
                        "Longitud de clave pública fuera de límites seguros en HandshakeChallengeResponse".into(),
                    ));
                }
                let pk_end = offset
                    .checked_add(pk_len)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en pk de HandshakeChallengeResponse".into()))?;
                if payload.len() < pk_end {
                    return Err(NetworkError::Serialization("Clave pública de HandshakeChallengeResponse incompleta".into()));
                }
                let public_key = payload[offset..pk_end].to_vec();
                offset = pk_end;

                let val_len_end = offset
                    .checked_add(4)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en cabecera val_id de HandshakeChallengeResponse".into()))?;
                if payload.len() < val_len_end {
                    return Err(NetworkError::Serialization("ValidatorId de HandshakeChallengeResponse truncado".into()));
                }
                let val_len = u32::from_le_bytes(payload[offset..val_len_end].try_into().unwrap()) as usize;
                offset = val_len_end;
                if val_len != 64 {
                    return Err(NetworkError::Serialization(
                        "ValidatorId debe tener exactamente 64 bytes en HandshakeChallengeResponse".into(),
                    ));
                }
                let val_end = offset
                    .checked_add(val_len)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en val_id de HandshakeChallengeResponse".into()))?;
                if payload.len() != val_end {
                    return Err(NetworkError::Serialization("ValidatorId de HandshakeChallengeResponse incompleto o con bytes residuales".into()));
                }
                let validator_id = payload[offset..val_end].to_vec();

                Ok(NetworkMessage::HandshakeChallengeResponse { signature, public_key, validator_id })
            }
            MessageType::GossipCompactBlock => {
                let mut offset = 0usize;
                if payload.len() < 4 {
                    return Err(NetworkError::Serialization("GossipCompactBlock truncado".into()));
                }
                let hdr_len = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                offset += 4;
                let hdr_end = offset
                    .checked_add(hdr_len)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en header de GossipCompactBlock".into()))?;
                if payload.len() < hdr_end {
                    return Err(NetworkError::Serialization("Header de GossipCompactBlock incompleto".into()));
                }
                let (header, consumed_hdr) = StorageCodec::decode_header(&payload[offset..hdr_end])
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                if consumed_hdr != hdr_len {
                    return Err(NetworkError::Serialization("Longitud de header inconsistente en GossipCompactBlock".into()));
                }
                offset = hdr_end;

                let cb_len_end = offset
                    .checked_add(4)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en cb_len".into()))?;
                if payload.len() < cb_len_end {
                    return Err(NetworkError::Serialization("Coinbase len truncada en GossipCompactBlock".into()));
                }
                let cb_len = u32::from_le_bytes(payload[offset..cb_len_end].try_into().unwrap()) as usize;
                offset = cb_len_end;
                let cb_end = offset
                    .checked_add(cb_len)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en coinbase".into()))?;
                if payload.len() < cb_end {
                    return Err(NetworkError::Serialization("Coinbase truncada en GossipCompactBlock".into()));
                }
                let (coinbase, consumed_cb) = StorageCodec::decode_transaction(&payload[offset..cb_end])
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                if consumed_cb != cb_len {
                    return Err(NetworkError::Serialization("Longitud de coinbase inconsistente en GossipCompactBlock".into()));
                }
                offset = cb_end;

                let cnt_end = offset
                    .checked_add(4)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en short_tx_ids count".into()))?;
                if payload.len() < cnt_end {
                    return Err(NetworkError::Serialization("Conteo short_tx_ids truncado".into()));
                }
                let count = u32::from_le_bytes(payload[offset..cnt_end].try_into().unwrap()) as usize;
                offset = cnt_end;
                if count > 20_000 {
                    return Err(NetworkError::Serialization("Demasiados short_tx_ids en GossipCompactBlock".into()));
                }
                let expected_end = offset
                    .checked_add(count.saturating_mul(16))
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en short_tx_ids".into()))?;
                if payload.len() != expected_end {
                    return Err(NetworkError::Serialization("Longitud inválida en short_tx_ids de GossipCompactBlock".into()));
                }
                let mut short_tx_ids = Vec::with_capacity(count);
                for _ in 0..count {
                    let mut id = [0u8; 16];
                    id.copy_from_slice(&payload[offset..offset + 16]);
                    offset += 16;
                    short_tx_ids.push(id);
                }

                Ok(NetworkMessage::GossipCompactBlock {
                    header: Box::new(header),
                    coinbase: Box::new(coinbase),
                    short_tx_ids,
                })
            }
            MessageType::GetPeers => {
                if !payload.is_empty() {
                    return Err(NetworkError::Serialization("Bytes residuales en GetPeers".into()));
                }
                Ok(NetworkMessage::GetPeers)
            }
            MessageType::PeersList => {
                if payload.len() < 4 {
                    return Err(NetworkError::Serialization("PeersList truncada".into()));
                }
                let count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                if count > 64 {
                    return Err(NetworkError::Serialization("Demasiados peers en PeersList".into()));
                }
                let mut offset = 4usize;
                let mut peers = Vec::with_capacity(count);
                for _ in 0..count {
                    let len_end = offset
                        .checked_add(4)
                        .ok_or_else(|| NetworkError::Serialization("Desbordamiento en PeersList".into()))?;
                    if payload.len() < len_end {
                        return Err(NetworkError::Serialization("Entrada de PeersList truncada".into()));
                    }
                    let str_len = u32::from_le_bytes(payload[offset..len_end].try_into().unwrap()) as usize;
                    offset = len_end;
                    if str_len > 256 {
                        return Err(NetworkError::Serialization("Endpoint demasiado largo en PeersList".into()));
                    }
                    let str_end = offset
                        .checked_add(str_len)
                        .ok_or_else(|| NetworkError::Serialization("Desbordamiento en string de PeersList".into()))?;
                    if payload.len() < str_end {
                        return Err(NetworkError::Serialization("Endpoint truncado en PeersList".into()));
                    }
                    let s = String::from_utf8(payload[offset..str_end].to_vec())
                        .map_err(|_| NetworkError::Serialization("UTF-8 inválido en PeersList".into()))?;
                    offset = str_end;
                    peers.push(s);
                }
                if offset != payload.len() {
                    return Err(NetworkError::Serialization(
                        "Bytes residuales en PeersList".into(),
                    ));
                }
                Ok(NetworkMessage::PeersList { peers })
            }
            MessageType::GetBlockTxs => {
                if payload.len() < 68 {
                    return Err(NetworkError::Serialization("GetBlockTxs truncado".into()));
                }
                let block_hash = Hash512::try_from_slice(&payload[0..64])
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                let count = u32::from_le_bytes(payload[64..68].try_into().unwrap()) as usize;
                if count > 20_000 {
                    return Err(NetworkError::Serialization("Demasiados índices en GetBlockTxs".into()));
                }
                let expected_end = 68usize
                    .checked_add(count.saturating_mul(4))
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en GetBlockTxs".into()))?;
                if payload.len() != expected_end {
                    return Err(NetworkError::Serialization("Longitud inválida en GetBlockTxs".into()));
                }
                let mut missing_indices = Vec::with_capacity(count);
                let mut offset = 68;
                for _ in 0..count {
                    missing_indices.push(u32::from_le_bytes(payload[offset..offset + 4].try_into().unwrap()));
                    offset += 4;
                }
                Ok(NetworkMessage::GetBlockTxs {
                    block_hash,
                    missing_indices,
                })
            }
            MessageType::BlockTxsResponse => {
                if payload.len() < 68 {
                    return Err(NetworkError::Serialization("BlockTxsResponse truncado".into()));
                }
                let block_hash = Hash512::try_from_slice(&payload[0..64])
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                let count = u32::from_le_bytes(payload[64..68].try_into().unwrap()) as usize;
                if count > 10_000 {
                    return Err(NetworkError::Serialization("Demasiadas transacciones en BlockTxsResponse".into()));
                }
                let mut offset = 68usize;
                let max_possible = payload.len().saturating_sub(offset) / 8;
                if count > max_possible || count > 10_000 {
                    return Err(NetworkError::Serialization(
                        "Conteo de transacciones excede tamaño físico en BlockTxsResponse".into(),
                    ));
                }
                let mut transactions = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let hdr_end = offset
                        .checked_add(8)
                        .ok_or_else(|| NetworkError::Serialization("Desbordamiento en cabecera BlockTxsResponse".into()))?;
                    if payload.len() < hdr_end {
                        return Err(NetworkError::Serialization("Cabecera de tx truncada en BlockTxsResponse".into()));
                    }
                    let idx = u32::from_le_bytes(payload[offset..offset + 4].try_into().unwrap());
                    let tx_len = u32::from_le_bytes(payload[offset + 4..offset + 8].try_into().unwrap()) as usize;
                    offset = hdr_end;
                    let tx_end = offset
                        .checked_add(tx_len)
                        .ok_or_else(|| NetworkError::Serialization("Desbordamiento en tx BlockTxsResponse".into()))?;
                    if payload.len() < tx_end {
                        return Err(NetworkError::Serialization("Tx truncada en BlockTxsResponse".into()));
                    }
                    let (tx, consumed) = StorageCodec::decode_transaction(&payload[offset..tx_end])
                        .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                    if consumed != tx_len {
                        return Err(NetworkError::Serialization("Longitud de tx inconsistente en BlockTxsResponse".into()));
                    }
                    offset = tx_end;
                    transactions.push((idx, tx));
                }
                if offset != payload.len() {
                    return Err(NetworkError::Serialization("Bytes residuales en BlockTxsResponse".into()));
                }
                Ok(NetworkMessage::BlockTxsResponse {
                    block_hash,
                    transactions,
                })
            }
            MessageType::GossipTimeoutVote => {
                if payload.len() < 8 + 64 + 8 + 4 {
                    return Err(NetworkError::Serialization("GossipTimeoutVote truncado".into()));
                }
                let view = ViewNumber::new(u64::from_le_bytes(payload[0..8].try_into().unwrap()));
                let voter_id = Hash512::try_from_slice(&payload[8..72])
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                let high_qc_view = ViewNumber::new(u64::from_le_bytes(payload[72..80].try_into().unwrap()));
                let sig_len = u32::from_le_bytes(payload[80..84].try_into().unwrap()) as usize;
                let sig_end = 84usize
                    .checked_add(sig_len)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en GossipTimeoutVote".into()))?;
                if sig_len > 16_384 || payload.len() != sig_end {
                    return Err(NetworkError::Serialization("Firma de GossipTimeoutVote inválida, truncada o residual".into()));
                }
                let signature = payload[84..sig_end].to_vec();
                Ok(NetworkMessage::GossipTimeoutVote {
                    timeout_vote: TimeoutVote {
                        view,
                        voter_id,
                        high_qc_view,
                        signature,
                    },
                })
            }
            MessageType::GossipTimeoutCert => {
                if payload.len() < 12 {
                    return Err(NetworkError::Serialization("GossipTimeoutCert truncado".into()));
                }
                let view = ViewNumber::new(u64::from_le_bytes(payload[0..8].try_into().unwrap()));
                let count = u32::from_le_bytes(payload[8..12].try_into().unwrap()) as usize;
                if count > 10_000 {
                    return Err(NetworkError::Serialization("Demasiadas firmas en GossipTimeoutCert".into()));
                }
                let mut offset = 12usize;
                let max_possible = (payload.len().saturating_sub(offset)) / 76;
                if count > max_possible || count > 10_000 {
                    return Err(NetworkError::Serialization(
                        "Conteo de firmas excede bytes físicos en GossipTimeoutCert".into(),
                    ));
                }
                let mut signatures = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let hdr_end = offset
                        .checked_add(64 + 8 + 4)
                        .ok_or_else(|| NetworkError::Serialization("Desbordamiento en GossipTimeoutCert".into()))?;
                    if payload.len() < hdr_end {
                        return Err(NetworkError::Serialization("Entrada de GossipTimeoutCert truncada".into()));
                    }
                    let voter_id = Hash512::try_from_slice(&payload[offset..offset + 64])
                        .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                    let high_qc_view = ViewNumber::new(u64::from_le_bytes(payload[offset + 64..offset + 72].try_into().unwrap()));
                    let sig_len = u32::from_le_bytes(payload[offset + 72..offset + 76].try_into().unwrap()) as usize;
                    offset = hdr_end;
                    let sig_end = offset
                        .checked_add(sig_len)
                        .ok_or_else(|| NetworkError::Serialization("Desbordamiento de firma en GossipTimeoutCert".into()))?;
                    if sig_len > 16_384 || payload.len() < sig_end {
                        return Err(NetworkError::Serialization("Firma inválida o truncada en GossipTimeoutCert".into()));
                    }
                    signatures.push((voter_id, high_qc_view, payload[offset..sig_end].to_vec()));
                    offset = sig_end;
                }
                let high_qc = if offset < payload.len() {
                    let has_qc = payload[offset];
                    offset += 1;
                    if has_qc == 1 {
                        if payload.len() < offset + 4 {
                            return Err(NetworkError::Serialization("Longitud high_qc truncada en TC".into()));
                        }
                        let qc_len = u32::from_le_bytes(payload[offset..offset + 4].try_into().unwrap()) as usize;
                        offset += 4;
                        let qc_end = offset.checked_add(qc_len).ok_or_else(|| {
                            NetworkError::Serialization("Desbordamiento high_qc en TC".into())
                        })?;
                        if payload.len() < qc_end {
                            return Err(NetworkError::Serialization("high_qc truncado en TC".into()));
                        }
                        let qc = StorageCodec::decode_qc(&payload[offset..qc_end])
                            .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                        offset = qc_end;
                        Some(qc)
                    } else if has_qc == 0 {
                        None
                    } else {
                        return Err(NetworkError::Serialization("Tag high_qc inválido en TC".into()));
                    }
                } else {
                    None
                };
                if offset != payload.len() {
                    return Err(NetworkError::Serialization("Bytes residuales en GossipTimeoutCert".into()));
                }
                Ok(NetworkMessage::GossipTimeoutCert {
                    timeout_cert: TimeoutCertificate { view, signatures, high_qc },
                })
            }
            MessageType::GetStateSnapshot => {
                if !payload.is_empty() {
                    return Err(NetworkError::Serialization(
                        "Bytes residuales en GetStateSnapshot".into(),
                    ));
                }
                Ok(NetworkMessage::GetStateSnapshot)
            }
            MessageType::StateSnapshotResponse => {
                if payload.len() < 8 + 64 + 4 {
                    return Err(NetworkError::Serialization("StateSnapshotResponse truncado".into()));
                }
                let height = BlockHeight::new(u64::from_le_bytes(payload[0..8].try_into().unwrap()));
                let state_root = Hash512::try_from_slice(&payload[8..72])
                    .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                let snap_len = u32::from_le_bytes(payload[72..76].try_into().unwrap()) as usize;
                let mut offset = 76usize
                    .checked_add(snap_len)
                    .ok_or_else(|| NetworkError::Serialization("Desbordamiento en StateSnapshotResponse".into()))?;
                if payload.len() < offset {
                    return Err(NetworkError::Serialization("Snapshot truncado en StateSnapshotResponse".into()));
                }
                let snapshot_bytes = payload[76..offset].to_vec();

                let (header, quorum_cert, child_header, child_qc) = if offset < payload.len() {
                    let has_proof = payload[offset];
                    offset += 1;
                    if has_proof == 1 || has_proof == 2 {
                        let hdr_len_end = offset.checked_add(4).ok_or_else(|| {
                            NetworkError::Serialization("Desbordamiento hdr_len en StateSnapshotResponse".into())
                        })?;
                        if payload.len() < hdr_len_end {
                            return Err(NetworkError::Serialization("hdr_len truncado en StateSnapshotResponse".into()));
                        }
                        let hdr_len = u32::from_le_bytes(payload[offset..hdr_len_end].try_into().unwrap()) as usize;
                        offset = hdr_len_end;
                        let hdr_end = offset.checked_add(hdr_len).ok_or_else(|| {
                            NetworkError::Serialization("Desbordamiento header en StateSnapshotResponse".into())
                        })?;
                        if payload.len() < hdr_end {
                            return Err(NetworkError::Serialization("header truncado en StateSnapshotResponse".into()));
                        }
                        let (hdr, consumed) = StorageCodec::decode_header(&payload[offset..hdr_end])
                            .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                        if consumed != hdr_len {
                            return Err(NetworkError::Serialization("header inconsistente en StateSnapshotResponse".into()));
                        }
                        offset = hdr_end;

                        let qc_len_end = offset.checked_add(4).ok_or_else(|| {
                            NetworkError::Serialization("Desbordamiento qc_len en StateSnapshotResponse".into())
                        })?;
                        if payload.len() < qc_len_end {
                            return Err(NetworkError::Serialization("qc_len truncado en StateSnapshotResponse".into()));
                        }
                        let qc_len = u32::from_le_bytes(payload[offset..qc_len_end].try_into().unwrap()) as usize;
                        offset = qc_len_end;
                        let qc_end = offset.checked_add(qc_len).ok_or_else(|| {
                            NetworkError::Serialization("Desbordamiento qc en StateSnapshotResponse".into())
                        })?;
                        if payload.len() < qc_end {
                            return Err(NetworkError::Serialization("qc truncado en StateSnapshotResponse".into()));
                        }
                        let qc = StorageCodec::decode_qc(&payload[offset..qc_end])
                            .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                        offset = qc_end;

                        if has_proof == 2 {
                            let chdr_len_end = offset.checked_add(4).ok_or_else(|| {
                                NetworkError::Serialization("Desbordamiento child_hdr_len en StateSnapshotResponse".into())
                            })?;
                            if payload.len() < chdr_len_end {
                                return Err(NetworkError::Serialization("child_hdr_len truncado en StateSnapshotResponse".into()));
                            }
                            let chdr_len = u32::from_le_bytes(payload[offset..chdr_len_end].try_into().unwrap()) as usize;
                            offset = chdr_len_end;
                            let chdr_end = offset.checked_add(chdr_len).ok_or_else(|| {
                                NetworkError::Serialization("Desbordamiento child_header en StateSnapshotResponse".into())
                            })?;
                            if payload.len() < chdr_end {
                                return Err(NetworkError::Serialization("child_header truncado en StateSnapshotResponse".into()));
                            }
                            let (child_hdr, c_consumed) = StorageCodec::decode_header(&payload[offset..chdr_end])
                                .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                            if c_consumed != chdr_len {
                                return Err(NetworkError::Serialization("child_header inconsistente en StateSnapshotResponse".into()));
                            }
                            offset = chdr_end;

                            let cqc_len_end = offset.checked_add(4).ok_or_else(|| {
                                NetworkError::Serialization("Desbordamiento child_qc_len en StateSnapshotResponse".into())
                            })?;
                            if payload.len() < cqc_len_end {
                                return Err(NetworkError::Serialization("child_qc_len truncado en StateSnapshotResponse".into()));
                            }
                            let cqc_len = u32::from_le_bytes(payload[offset..cqc_len_end].try_into().unwrap()) as usize;
                            offset = cqc_len_end;
                            let cqc_end = offset.checked_add(cqc_len).ok_or_else(|| {
                                NetworkError::Serialization("Desbordamiento child_qc en StateSnapshotResponse".into())
                            })?;
                            if payload.len() < cqc_end {
                                return Err(NetworkError::Serialization("child_qc truncado en StateSnapshotResponse".into()));
                            }
                            let c_qc = StorageCodec::decode_qc(&payload[offset..cqc_end])
                                .map_err(|e| NetworkError::Serialization(e.to_string()))?;
                            offset = cqc_end;
                            (Some(Box::new(hdr)), Some(qc), Some(Box::new(child_hdr)), Some(c_qc))
                        } else {
                            (Some(Box::new(hdr)), Some(qc), None, None)
                        }
                    } else if has_proof == 0 {
                        (None, None, None, None)
                    } else {
                        return Err(NetworkError::Serialization("Tag de prueba inválido en StateSnapshotResponse".into()));
                    }
                } else {
                    (None, None, None, None)
                };

                if offset != payload.len() {
                    return Err(NetworkError::Serialization("Bytes residuales en StateSnapshotResponse".into()));
                }

                Ok(NetworkMessage::StateSnapshotResponse {
                    height,
                    state_root,
                    snapshot_bytes,
                    header,
                    quorum_cert,
                    child_header,
                    child_qc,
                })
            }
            MessageType::IHave | MessageType::IWant => {
                if payload.len() < 1 + 4 {
                    return Err(NetworkError::Serialization("IHave/IWant truncado".into()));
                }
                let topic = payload[0];
                let count = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
                if count > 128 {
                    return Err(NetworkError::Serialization(
                        "Demasiados IDs en IHave/IWant (máx 128)".into(),
                    ));
                }
                let expected_len = 5 + count * 32;
                if payload.len() != expected_len {
                    return Err(NetworkError::Serialization(
                        "Longitud inválida en IHave/IWant".into(),
                    ));
                }
                let mut ids = Vec::with_capacity(count);
                let mut offset = 5usize;
                for _ in 0..count {
                    let mut id = [0u8; 32];
                    id.copy_from_slice(&payload[offset..offset + 32]);
                    ids.push(id);
                    offset += 32;
                }
                if msg_type == MessageType::IHave {
                    Ok(NetworkMessage::IHave { topic, ids })
                } else {
                    Ok(NetworkMessage::IWant { topic, ids })
                }
            }
            MessageType::SubscribeTopics => {
                if payload.is_empty() {
                    return Err(NetworkError::Serialization("SubscribeTopics vacío".into()));
                }
                let count = payload[0] as usize;
                if count > 64 || payload.len() != 1 + count {
                    return Err(NetworkError::Serialization(
                        "Longitud inválida en SubscribeTopics (máx 64 tópicos)".into(),
                    ));
                }
                let topics = payload[1..1 + count].to_vec();
                let mut seen = std::collections::HashSet::with_capacity(count);
                for &t in &topics {
                    if t > 63 || !seen.insert(t) {
                        return Err(NetworkError::Serialization(
                            "Tópico fuera de rango (> 63) o duplicado en SubscribeTopics".into(),
                        ));
                    }
                }
                Ok(NetworkMessage::SubscribeTopics { topics })
            }
            MessageType::TopicEnvelope => {
                if payload.len() < 2 {
                    return Err(NetworkError::Serialization("TopicEnvelope truncado".into()));
                }
                let topic = payload[0];
                if topic == 0 || topic > 63 {
                    return Err(NetworkError::Serialization(
                        "Tópico fuera de rango en TopicEnvelope (debe estar en 1..=63)".into(),
                    ));
                }
                let inner_type = MessageType::try_from(payload[1])?;
                if matches!(
                    inner_type,
                    MessageType::TopicEnvelope
                        | MessageType::ChunkedFrame
                        | MessageType::Handshake
                        | MessageType::HandshakeAck
                        | MessageType::HandshakeChallenge
                        | MessageType::HandshakeChallengeResponse
                        | MessageType::Ping
                        | MessageType::Pong
                        | MessageType::GetPeers
                        | MessageType::PeersList
                        | MessageType::SubscribeTopics
                        | MessageType::IHave
                        | MessageType::IWant
                ) {
                    return Err(NetworkError::Serialization(
                        "Tipo de mensaje no permitido dentro de TopicEnvelope".into(),
                    ));
                }
                let inner = Self::decode(inner_type, &payload[2..])?;
                Ok(NetworkMessage::TopicEnvelope {
                    topic,
                    payload: Box::new(inner),
                })
            }
            MessageType::ChunkedFrame => Err(NetworkError::Serialization(
                "ChunkedFrame debe ensamblarse en la capa de transporte antes de MessageCodec::decode".into(),
            )),
        }
    }
}
