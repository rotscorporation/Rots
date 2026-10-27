//! Codec de serialización y deserialización binaria canónica para almacenamiento en disco.

use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber};
use rots_crypto_hash::Hash512;
use rots_tx::Transaction;
use rots_types::BlockHeight;

use crate::error::StorageError;

#[inline]
pub(crate) fn read_u32_le(bytes: &[u8], offset: &mut usize) -> Result<u32, StorageError> {
    if bytes.len() < *offset + 4 {
        return Err(StorageError::SerializationError(format!(
            "Bytes insuficientes para leer u32 en offset {}",
            *offset
        )));
    }
    let val = u32::from_le_bytes(
        bytes[*offset..*offset + 4]
            .try_into()
            .map_err(|_| StorageError::SerializationError("Error al convertir slice a [u8; 4]".into()))?,
    );
    *offset += 4;
    Ok(val)
}

#[inline]
pub(crate) fn read_u64_le(bytes: &[u8], offset: &mut usize) -> Result<u64, StorageError> {
    if bytes.len() < *offset + 8 {
        return Err(StorageError::SerializationError(format!(
            "Bytes insuficientes para leer u64 en offset {}",
            *offset
        )));
    }
    let val = u64::from_le_bytes(
        bytes[*offset..*offset + 8]
            .try_into()
            .map_err(|_| StorageError::SerializationError("Error al convertir slice a [u8; 8]".into()))?,
    );
    *offset += 8;
    Ok(val)
}

#[inline]
pub(crate) fn read_u128_le(bytes: &[u8], offset: &mut usize) -> Result<u128, StorageError> {
    if bytes.len() < *offset + 16 {
        return Err(StorageError::SerializationError(format!(
            "Bytes insuficientes para leer u128 en offset {}",
            *offset
        )));
    }
    let val = u128::from_le_bytes(
        bytes[*offset..*offset + 16]
            .try_into()
            .map_err(|_| StorageError::SerializationError("Error al convertir slice a [u8; 16]".into()))?,
    );
    *offset += 16;
    Ok(val)
}

#[inline]
pub(crate) fn read_hash512(bytes: &[u8], offset: &mut usize) -> Result<Hash512, StorageError> {
    if bytes.len() < *offset + 64 {
        return Err(StorageError::SerializationError(format!(
            "Bytes insuficientes para leer Hash512 en offset {}",
            *offset
        )));
    }
    let hash = Hash512::try_from_slice(&bytes[*offset..*offset + 64])
        .map_err(|e| StorageError::SerializationError(e.to_string()))?;
    *offset += 64;
    Ok(hash)
}

/// Serializador binario determinista para tipos del consenso y del ledger.
pub struct StorageCodec;

impl StorageCodec {
    /// Serializa un QuorumCertificate a bytes.
    pub fn encode_qc(qc: &QuorumCertificate) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(qc.block_hash.as_bytes());
        buf.extend_from_slice(&qc.view.as_u64().to_le_bytes());
        buf.extend_from_slice(&qc.height.as_u64().to_le_bytes());
        buf.extend_from_slice(&(qc.signatures.len() as u32).to_le_bytes());

        for (voter_id, sig) in &qc.signatures {
            buf.extend_from_slice(voter_id.as_bytes());
            buf.extend_from_slice(&(sig.len() as u32).to_le_bytes());
            buf.extend_from_slice(sig);
        }

        buf
    }

    /// Deserializa un QuorumCertificate desde bytes de forma segura sin pánicos.
    pub fn decode_qc(bytes: &[u8]) -> Result<QuorumCertificate, StorageError> {
        let mut offset = 0;
        let block_hash = read_hash512(bytes, &mut offset)?;
        let view = ViewNumber::new(read_u64_le(bytes, &mut offset)?);
        let height = BlockHeight::new(read_u64_le(bytes, &mut offset)?);
        let sig_count = read_u32_le(bytes, &mut offset)? as usize;

        let min_sig_size = 64 + 4;
        let max_possible = bytes.len().saturating_sub(offset) / min_sig_size;
        if sig_count > max_possible || sig_count > 10_000 {
            return Err(StorageError::SerializationError(
                "Conteo de firmas en QC excede el tamaño físico restante del payload".into(),
            ));
        }

        let mut signatures = Vec::with_capacity(sig_count.min(256));
        for _ in 0..sig_count {
            let voter = read_hash512(bytes, &mut offset)?;
            let sig_len = read_u32_le(bytes, &mut offset)? as usize;

            if bytes.len() < offset + sig_len {
                return Err(StorageError::SerializationError("Cuerpo de firma de QC truncado".into()));
            }
            let sig = bytes[offset..offset + sig_len].to_vec();
            offset += sig_len;

            signatures.push((voter, sig));
        }

        Ok(QuorumCertificate {
            block_hash,
            view,
            height,
            signatures,
        })
    }

    /// Serializa una cabecera de bloque.
    pub fn encode_header(header: &BlockHeader) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(header.parent_hash.as_bytes());
        buf.extend_from_slice(&header.height.as_u64().to_le_bytes());
        buf.extend_from_slice(&header.view.as_u64().to_le_bytes());
        buf.extend_from_slice(header.tx_merkle_root.as_bytes());
        buf.extend_from_slice(header.state_root.as_bytes());
        buf.extend_from_slice(&header.timestamp.to_le_bytes());
        buf.extend_from_slice(header.proposer.as_bytes());

        let qc_bytes = Self::encode_qc(&header.justify_qc);
        buf.extend_from_slice(&(qc_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&qc_bytes);
        buf
    }

    /// Deserializa una cabecera de bloque de forma segura sin pánicos.
    pub fn decode_header(bytes: &[u8]) -> Result<(BlockHeader, usize), StorageError> {
        let mut offset = 0;
        let parent_hash = read_hash512(bytes, &mut offset)?;
        let height = BlockHeight::new(read_u64_le(bytes, &mut offset)?);
        let view = ViewNumber::new(read_u64_le(bytes, &mut offset)?);
        let tx_merkle_root = read_hash512(bytes, &mut offset)?;
        let state_root = read_hash512(bytes, &mut offset)?;
        let timestamp = read_u64_le(bytes, &mut offset)?;
        let proposer = read_hash512(bytes, &mut offset)?;

        let qc_len = read_u32_le(bytes, &mut offset)? as usize;
        if bytes.len() < offset + qc_len {
            return Err(StorageError::SerializationError("Justify QC truncado en cabecera".into()));
        }
        let justify_qc = Self::decode_qc(&bytes[offset..offset + qc_len])?;
        offset += qc_len;

        let header = BlockHeader {
            parent_hash,
            height,
            view,
            tx_merkle_root,
            state_root,
            timestamp,
            proposer,
            justify_qc,
        };

        Ok((header, offset))
    }

    /// Serializa un bloque completo (Cabecera + Transacciones).
    pub fn encode_block(block: &Block) -> Vec<u8> {
        let mut buf = Vec::new();
        let header_bytes = Self::encode_header(&block.header);
        buf.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&header_bytes);

        buf.extend_from_slice(&(block.transactions.len() as u32).to_le_bytes());
        for tx in &block.transactions {
            let tx_bytes = tx.to_bytes_with_witness();
            buf.extend_from_slice(&(tx_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&tx_bytes);
        }

        buf
    }

    /// Serializa una transacción individual a formato binario.
    pub fn encode_transaction(tx: &Transaction) -> Vec<u8> {
        tx.to_bytes_with_witness()
    }

    /// Deserializa una transacción desde bytes.
    pub fn decode_transaction(bytes: &[u8]) -> Result<(Transaction, usize), StorageError> {
        Transaction::from_bytes_with_witness(bytes)
            .map_err(|e| StorageError::SerializationError(e.to_string()))
    }

    /// Deserializa un bloque completo de forma segura sin pánicos.
    pub fn decode_block(bytes: &[u8]) -> Result<Block, StorageError> {
        let mut offset = 0;
        let header_len = read_u32_le(bytes, &mut offset)? as usize;

        if bytes.len() < offset + header_len {
            return Err(StorageError::SerializationError("Cabecera de bloque truncada".into()));
        }
        let (header, _) = Self::decode_header(&bytes[offset..offset + header_len])?;
        offset += header_len;

        let tx_count = read_u32_le(bytes, &mut offset)? as usize;

        let min_tx_size = 4;
        let max_possible = bytes.len().saturating_sub(offset) / min_tx_size;
        if tx_count > max_possible || tx_count > 50_000 {
            return Err(StorageError::SerializationError(
                "Conteo de transacciones en bloque excede el tamaño físico restante del payload".into(),
            ));
        }

        let mut transactions = Vec::with_capacity(tx_count.min(512));
        for _ in 0..tx_count {
            let tx_len = read_u32_le(bytes, &mut offset)? as usize;

            if bytes.len() < offset + tx_len {
                return Err(StorageError::SerializationError("Cuerpo de transacción truncado".into()));
            }
            let (tx, _) = Self::decode_transaction(&bytes[offset..offset + tx_len])?;
            offset += tx_len;
            transactions.push(tx);
        }

        Block::new(header, transactions).map_err(|e| StorageError::SerializationError(e.to_string()))
    }
}
