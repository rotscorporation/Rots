//! Codec de serialización y deserialización binaria canónica para almacenamiento en disco.

use std::collections::HashMap;

use rots_consensus_types::{
    Block, BlockHeader, ProvenCrossShardReceipt, QuorumCertificate, ShardHeaderAnchor, ShardId,
    ViewNumber, MAX_INCOMING_RECEIPTS_PER_BLOCK, MAX_SHARD_ANCHORS_PER_BLOCK,
};
use rots_crypto_hash::Hash512;
use rots_tx::{CompactBatchTx, Transaction};
use rots_types::BlockHeight;

use crate::error::StorageError;

/// Marcador de bloque con tabla de deduplicación de claves públicas (`"PKD1"` en LE > 50.000).
const BLOCK_PK_DEDUP_TAG: u32 = u32::from_le_bytes(*b"PKD1");
/// Prefijo de 2 bytes para referencia a `pk_table[idx: u16]` dentro de `TxInput::public_key`.
const PK_REF_PREFIX: [u8; 2] = [0xFF, 0xFE];

#[inline]
pub(crate) fn read_u16_le(bytes: &[u8], offset: &mut usize) -> Result<u16, StorageError> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| StorageError::SerializationError("Desbordamiento de offset al leer u16".into()))?;
    if bytes.len() < end {
        return Err(StorageError::SerializationError(format!(
            "Bytes insuficientes para leer u16 en offset {}",
            *offset
        )));
    }
    let val = u16::from_le_bytes([bytes[*offset], bytes[*offset + 1]]);
    *offset = end;
    Ok(val)
}

#[inline]
pub(crate) fn read_u32_le(bytes: &[u8], offset: &mut usize) -> Result<u32, StorageError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| StorageError::SerializationError("Desbordamiento de offset al leer u32".into()))?;
    if bytes.len() < end {
        return Err(StorageError::SerializationError(format!(
            "Bytes insuficientes para leer u32 en offset {}",
            *offset
        )));
    }
    let val = u32::from_le_bytes(
        bytes[*offset..end]
            .try_into()
            .map_err(|_| StorageError::SerializationError("Error al convertir slice a [u8; 4]".into()))?,
    );
    *offset = end;
    Ok(val)
}

#[inline]
pub(crate) fn read_u64_le(bytes: &[u8], offset: &mut usize) -> Result<u64, StorageError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| StorageError::SerializationError("Desbordamiento de offset al leer u64".into()))?;
    if bytes.len() < end {
        return Err(StorageError::SerializationError(format!(
            "Bytes insuficientes para leer u64 en offset {}",
            *offset
        )));
    }
    let val = u64::from_le_bytes(
        bytes[*offset..end]
            .try_into()
            .map_err(|_| StorageError::SerializationError("Error al convertir slice a [u8; 8]".into()))?,
    );
    *offset = end;
    Ok(val)
}

#[inline]
pub(crate) fn read_u128_le(bytes: &[u8], offset: &mut usize) -> Result<u128, StorageError> {
    let end = offset
        .checked_add(16)
        .ok_or_else(|| StorageError::SerializationError("Desbordamiento de offset al leer u128".into()))?;
    if bytes.len() < end {
        return Err(StorageError::SerializationError(format!(
            "Bytes insuficientes para leer u128 en offset {}",
            *offset
        )));
    }
    let val = u128::from_le_bytes(
        bytes[*offset..end]
            .try_into()
            .map_err(|_| StorageError::SerializationError("Error al convertir slice a [u8; 16]".into()))?,
    );
    *offset = end;
    Ok(val)
}

#[inline]
pub(crate) fn read_hash512(bytes: &[u8], offset: &mut usize) -> Result<Hash512, StorageError> {
    let end = offset
        .checked_add(64)
        .ok_or_else(|| StorageError::SerializationError("Desbordamiento de offset al leer Hash512".into()))?;
    if bytes.len() < end {
        return Err(StorageError::SerializationError(format!(
            "Bytes insuficientes para leer Hash512 en offset {}",
            *offset
        )));
    }
    let hash = Hash512::try_from_slice(&bytes[*offset..end])
        .map_err(|e| StorageError::SerializationError(e.to_string()))?;
    *offset = end;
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

            let sig_end = offset
                .checked_add(sig_len)
                .ok_or_else(|| StorageError::SerializationError("Desbordamiento en longitud de firma QC".into()))?;
            if bytes.len() < sig_end {
                return Err(StorageError::SerializationError("Cuerpo de firma de QC truncado".into()));
            }
            let sig = bytes[offset..sig_end].to_vec();
            offset = sig_end;

            signatures.push((voter, sig));
        }

        if offset != bytes.len() {
            return Err(StorageError::SerializationError(
                "Bytes excedentes inesperados al final de QuorumCertificate".into(),
            ));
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
        buf.extend_from_slice(&(header.proposer_signature.len() as u32).to_le_bytes());
        buf.extend_from_slice(&header.proposer_signature);
        if !header.outgoing_receipts_root.is_zero() {
            buf.extend_from_slice(b"ORR1");
            buf.extend_from_slice(header.outgoing_receipts_root.as_bytes());
        }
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
        let qc_end = offset
            .checked_add(qc_len)
            .ok_or_else(|| StorageError::SerializationError("Desbordamiento en longitud de justify_qc".into()))?;
        if bytes.len() < qc_end {
            return Err(StorageError::SerializationError("Justify QC truncado en cabecera".into()));
        }
        let justify_qc = Self::decode_qc(&bytes[offset..qc_end])?;
        offset = qc_end;

        let sig_len = read_u32_le(bytes, &mut offset)? as usize;
        let sig_end = offset.checked_add(sig_len).ok_or_else(|| {
            StorageError::SerializationError("Desbordamiento en proposer_signature".into())
        })?;
        if sig_len > 16_384 || bytes.len() < sig_end {
            return Err(StorageError::SerializationError(
                "proposer_signature inválida o truncada en cabecera".into(),
            ));
        }
        let proposer_signature = bytes[offset..sig_end].to_vec();
        offset = sig_end;

        let outgoing_receipts_root = if bytes.len().saturating_sub(offset) >= 68
            && &bytes[offset..offset + 4] == b"ORR1"
        {
            offset += 4;
            read_hash512(bytes, &mut offset)?
        } else {
            Hash512::ZERO
        };

        let header = BlockHeader {
            parent_hash,
            height,
            view,
            tx_merkle_root,
            state_root,
            timestamp,
            proposer,
            justify_qc,
            proposer_signature,
            outgoing_receipts_root,
        };

        Ok((header, offset))
    }

    /// Serializa un bloque completo (Cabecera + Tabla opcional de PKs deduplicadas + Transacciones).
    ///
    /// Si una misma `public_key` (> 4 bytes) aparece en 2 o más entradas del bloque, se emite una
    /// única vez en una tabla de claves del bloque (`PKD1`) y cada entrada la referencia mediante
    /// un índice `u16` (4 bytes), reduciendo TXs repetidas de Falcon-1024 de ~3,2 KB a ~1,45 KB.
    pub fn encode_block(block: &Block) -> Vec<u8> {
        let mut buf = Vec::new();
        let header_bytes = Self::encode_header(&block.header);
        buf.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&header_bytes);

        // Detectar claves públicas repetidas en orden determinista de aparición.
        // AUD9-B07: Desactivar PKD1 si algún input contiene literalmente 4 bytes con prefijo `PK_REF_PREFIX`
        // (`[0xFF, 0xFE, ..]`) para preservar la biyección exacta del codec sin colisión in-band.
        let has_literal_pk_ref_collision = block.transactions.iter().any(|tx| {
            tx.inputs.iter().any(|inp| {
                inp.public_key.len() == 4
                    && inp.public_key[0] == PK_REF_PREFIX[0]
                    && inp.public_key[1] == PK_REF_PREFIX[1]
            })
        });
        let mut counts: HashMap<&[u8], usize> = HashMap::new();
        if !has_literal_pk_ref_collision {
            for tx in &block.transactions {
                for input in &tx.inputs {
                    if input.public_key.len() > 4 {
                        *counts.entry(input.public_key.as_slice()).or_insert(0) += 1;
                    }
                }
            }
        }
        let mut pk_table: Vec<&[u8]> = Vec::new();
        let mut pk_to_idx: HashMap<&[u8], u16> = HashMap::new();
        for tx in &block.transactions {
            for input in &tx.inputs {
                let pk = input.public_key.as_slice();
                if pk.len() > 4
                    && counts.get(pk).copied().unwrap_or(0) >= 2
                    && !pk_to_idx.contains_key(pk)
                    && pk_table.len() < (u16::MAX as usize)
                {
                    let idx = pk_table.len() as u16;
                    pk_table.push(pk);
                    pk_to_idx.insert(pk, idx);
                }
            }
        }

        if !pk_table.is_empty() {
            buf.extend_from_slice(&BLOCK_PK_DEDUP_TAG.to_le_bytes());
            buf.extend_from_slice(&(pk_table.len() as u16).to_le_bytes());
            for pk in &pk_table {
                buf.extend_from_slice(&(pk.len() as u32).to_le_bytes());
                buf.extend_from_slice(pk);
            }
        }

        buf.extend_from_slice(&(block.transactions.len() as u32).to_le_bytes());
        for tx in &block.transactions {
            let tx_bytes = if !pk_to_idx.is_empty()
                && tx
                    .inputs
                    .iter()
                    .any(|inp| pk_to_idx.contains_key(inp.public_key.as_slice()))
            {
                let mut dedup_tx = tx.clone();
                for inp in &mut dedup_tx.inputs {
                    if let Some(&idx) = pk_to_idx.get(inp.public_key.as_slice()) {
                        let le = idx.to_le_bytes();
                        inp.public_key = vec![PK_REF_PREFIX[0], PK_REF_PREFIX[1], le[0], le[1]];
                    }
                }
                dedup_tx.to_bytes_with_witness()
            } else {
                tx.to_bytes_with_witness()
            };
            buf.extend_from_slice(&(tx_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&tx_bytes);
        }

        if !block.equivocations.is_empty() {
            buf.extend_from_slice(b"EQV1");
            buf.extend_from_slice(&(block.equivocations.len() as u32).to_le_bytes());
            for (v1, v2) in &block.equivocations {
                for v in [v1, v2] {
                    buf.extend_from_slice(v.block_hash.as_bytes());
                    buf.extend_from_slice(&v.view.as_u64().to_le_bytes());
                    buf.extend_from_slice(&v.height.as_u64().to_le_bytes());
                    buf.extend_from_slice(v.voter.as_bytes());
                    buf.extend_from_slice(&(v.signature.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&v.signature);
                }
            }
        }

        if let Some(ref batch_proof) = block.batch_sig_proof {
            let proof_bytes = batch_proof.to_bytes();
            buf.extend_from_slice(b"BSG1");
            buf.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&proof_bytes);
        }

        if !block.shard_anchors.is_empty() {
            let has_bindings = block.shard_anchors.iter().any(|a| a.header_binding.is_some());
            buf.extend_from_slice(if has_bindings { b"SHA2" } else { b"SHA1" });
            buf.extend_from_slice(&(block.shard_anchors.len() as u32).to_le_bytes());
            for anchor in &block.shard_anchors {
                buf.extend_from_slice(&anchor.shard_id.as_u16().to_le_bytes());
                buf.extend_from_slice(&anchor.height.as_u64().to_le_bytes());
                buf.extend_from_slice(&anchor.view.as_u64().to_le_bytes());
                buf.extend_from_slice(anchor.block_hash.as_bytes());
                buf.extend_from_slice(anchor.state_root.as_bytes());
                buf.extend_from_slice(anchor.outgoing_receipts_root.as_bytes());
                let qc_bytes = Self::encode_qc(&anchor.qc);
                buf.extend_from_slice(&(qc_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(&qc_bytes);
                if has_bindings {
                    match &anchor.header_binding {
                        Some(binding) => {
                            buf.push(1u8);
                            buf.extend_from_slice(&binding.to_bytes());
                        }
                        None => buf.push(0u8),
                    }
                }
            }
        }

        if !block.incoming_receipts.is_empty() {
            buf.extend_from_slice(b"IRC1");
            buf.extend_from_slice(&(block.incoming_receipts.len() as u32).to_le_bytes());
            for proven in &block.incoming_receipts {
                let p_bytes = proven.to_bytes();
                buf.extend_from_slice(&p_bytes);
            }
        }

        if !block.shard_equivocations.is_empty() {
            buf.extend_from_slice(b"SEQ1");
            buf.extend_from_slice(&(block.shard_equivocations.len() as u32).to_le_bytes());
            for (sid, v1, v2) in &block.shard_equivocations {
                buf.extend_from_slice(&sid.as_u16().to_le_bytes());
                for v in [v1, v2] {
                    buf.extend_from_slice(v.block_hash.as_bytes());
                    buf.extend_from_slice(&v.view.as_u64().to_le_bytes());
                    buf.extend_from_slice(&v.height.as_u64().to_le_bytes());
                    buf.extend_from_slice(v.voter.as_bytes());
                    buf.extend_from_slice(&(v.signature.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&v.signature);
                }
            }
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

        let header_end = offset
            .checked_add(header_len)
            .ok_or_else(|| StorageError::SerializationError("Desbordamiento en longitud de cabecera".into()))?;
        if bytes.len() < header_end {
            return Err(StorageError::SerializationError("Cabecera de bloque truncada".into()));
        }
        let (header, header_consumed) = Self::decode_header(&bytes[offset..header_end])?;
        if header_consumed != header_len {
            return Err(StorageError::SerializationError(
                "Longitud declarada de cabecera no coincide con los bytes consumidos".into(),
            ));
        }
        offset = header_end;

        let first_u32 = read_u32_le(bytes, &mut offset)?;
        let (pk_table, tx_count) = if first_u32 == BLOCK_PK_DEDUP_TAG {
            let pk_table_len = read_u16_le(bytes, &mut offset)? as usize;
            let mut table = Vec::with_capacity(pk_table_len.min(1024));
            for _ in 0..pk_table_len {
                let pk_len = read_u32_le(bytes, &mut offset)? as usize;
                if pk_len == 0 || pk_len > 16_384 || bytes.len().saturating_sub(offset) < pk_len {
                    return Err(StorageError::SerializationError(
                        "Entrada inválida o truncada en tabla de claves deduplicadas del bloque".into(),
                    ));
                }
                table.push(bytes[offset..offset + pk_len].to_vec());
                offset += pk_len;
            }
            let count = read_u32_le(bytes, &mut offset)? as usize;
            (table, count)
        } else {
            (Vec::new(), first_u32 as usize)
        };

        let min_tx_size = 4;
        let max_possible = bytes.len().saturating_sub(offset) / min_tx_size;
        if tx_count > max_possible || tx_count > 50_000 {
            return Err(StorageError::SerializationError(
                "Conteo de transacciones en bloque excede el tamaño físico restante del payload".into(),
            ));
        }

        let mut transactions = Vec::with_capacity(tx_count.min(512));
        // A-09: Acotar peso expandido acumulado ANTES de clonar claves PKD1 (evita amplificación 4096x OOM)
        let mut expanded_weight: usize = 0;
        for _ in 0..tx_count {
            let tx_len = read_u32_le(bytes, &mut offset)? as usize;

            let tx_end = offset
                .checked_add(tx_len)
                .ok_or_else(|| StorageError::SerializationError("Desbordamiento en longitud de transacción".into()))?;
            if bytes.len() < tx_end {
                return Err(StorageError::SerializationError("Cuerpo de transacción truncado".into()));
            }
            expanded_weight = expanded_weight
                .checked_add(tx_len)
                .ok_or_else(|| StorageError::SerializationError("Overflow en peso acumulado de bloque".into()))?;
            if expanded_weight > rots_consensus_types::block::MAX_BLOCK_WEIGHT_BYTES {
                return Err(StorageError::SerializationError(
                    "Peso de transacciones excede MAX_BLOCK_WEIGHT_BYTES".into(),
                ));
            }
            let (mut tx, tx_consumed) = Self::decode_transaction(&bytes[offset..tx_end])?;
            if tx_consumed != tx_len {
                return Err(StorageError::SerializationError(
                    "Longitud declarada de transacción no coincide con los bytes consumidos".into(),
                ));
            }
            if !pk_table.is_empty() {
                for inp in &mut tx.inputs {
                    if inp.public_key.len() == 4
                        && inp.public_key[0] == PK_REF_PREFIX[0]
                        && inp.public_key[1] == PK_REF_PREFIX[1]
                    {
                        let idx = u16::from_le_bytes([inp.public_key[2], inp.public_key[3]]) as usize;
                        let resolved = pk_table.get(idx).ok_or_else(|| {
                            StorageError::SerializationError(format!(
                                "Índice de clave pública deduplicada fuera de rango: {idx}"
                            ))
                        })?;
                        expanded_weight = expanded_weight
                            .checked_add(resolved.len().saturating_sub(4))
                            .ok_or_else(|| StorageError::SerializationError("Overflow en expansión PKD1".into()))?;
                        if expanded_weight > rots_consensus_types::block::MAX_BLOCK_WEIGHT_BYTES {
                            return Err(StorageError::SerializationError(
                                "Bloque expandido PKD1 excede MAX_BLOCK_WEIGHT_BYTES".into(),
                            ));
                        }
                        inp.public_key = resolved.clone();
                    }
                }
            }
            offset = tx_end;
            transactions.push(tx);
        }

        let mut equivocations = Vec::new();
        if offset < bytes.len() && bytes.len().saturating_sub(offset) >= 8 && &bytes[offset..offset + 4] == b"EQV1" {
            offset += 4;
            let eq_count = read_u32_le(bytes, &mut offset)? as usize;
            if eq_count > rots_consensus_types::block::MAX_BLOCK_EQUIVOCATIONS {
                return Err(StorageError::SerializationError(
                    "Cantidad de evidencias de equivocación excede el máximo permitido".into(),
                ));
            }
            equivocations.reserve(eq_count);
            for _ in 0..eq_count {
                let mut pair = Vec::with_capacity(2);
                for _ in 0..2 {
                    let block_hash = read_hash512(bytes, &mut offset)?;
                    let view = ViewNumber::new(read_u64_le(bytes, &mut offset)?);
                    let height = BlockHeight::new(read_u64_le(bytes, &mut offset)?);
                    let voter = read_hash512(bytes, &mut offset)?;
                    let sig_len = read_u32_le(bytes, &mut offset)? as usize;
                    if sig_len > 16_384 || bytes.len().saturating_sub(offset) < sig_len {
                        return Err(StorageError::SerializationError(
                            "Firma de voto truncada o excesiva en evidencia de equivocación".into(),
                        ));
                    }
                    let signature = bytes[offset..offset + sig_len].to_vec();
                    offset += sig_len;
                    pair.push(rots_consensus_types::Vote {
                        block_hash,
                        view,
                        height,
                        voter,
                        signature,
                    });
                }
                let v2 = pair.pop().unwrap();
                let v1 = pair.pop().unwrap();
                equivocations.push((v1, v2));
            }
        }

        let mut batch_sig_proof = None;
        if offset < bytes.len() && bytes.len().saturating_sub(offset) >= 8 && &bytes[offset..offset + 4] == b"BSG1" {
            offset += 4;
            let proof_len = read_u32_le(bytes, &mut offset)? as usize;
            if proof_len > rots_consensus_types::block::MAX_BLOCK_WEIGHT_BYTES
                || bytes.len().saturating_sub(offset) < proof_len
            {
                return Err(StorageError::SerializationError(
                    "BatchSignatureProof truncado o excesivo en bloque".into(),
                ));
            }
            let proof = rots_crypto_zk::BatchSignatureProof::from_bytes(
                &bytes[offset..offset + proof_len],
            )
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;
            offset += proof_len;
            batch_sig_proof = Some(proof);
        }

        let mut shard_anchors = Vec::new();
        if offset < bytes.len()
            && bytes.len().saturating_sub(offset) >= 8
            && (&bytes[offset..offset + 4] == b"SHA1" || &bytes[offset..offset + 4] == b"SHA2")
        {
            let is_v2 = &bytes[offset..offset + 4] == b"SHA2";
            offset += 4;
            let anchor_count = read_u32_le(bytes, &mut offset)? as usize;
            if anchor_count > MAX_SHARD_ANCHORS_PER_BLOCK {
                return Err(StorageError::SerializationError(
                    "Cantidad de ShardHeaderAnchor excede MAX_SHARD_ANCHORS_PER_BLOCK".into(),
                ));
            }
            shard_anchors.reserve(anchor_count);
            for _ in 0..anchor_count {
                let shard_id = ShardId::new(read_u16_le(bytes, &mut offset)?);
                let height = BlockHeight::new(read_u64_le(bytes, &mut offset)?);
                let view = ViewNumber::new(read_u64_le(bytes, &mut offset)?);
                let block_hash = read_hash512(bytes, &mut offset)?;
                let state_root = read_hash512(bytes, &mut offset)?;
                let outgoing_receipts_root = read_hash512(bytes, &mut offset)?;
                let qc_len = read_u32_le(bytes, &mut offset)? as usize;
                let qc_end = offset.checked_add(qc_len).ok_or_else(|| {
                    StorageError::SerializationError("Overflow en longitud de QC en ShardHeaderAnchor".into())
                })?;
                if qc_len > rots_consensus_types::block::MAX_BLOCK_WEIGHT_BYTES || bytes.len() < qc_end {
                    return Err(StorageError::SerializationError(
                        "QC truncado o excesivo en ShardHeaderAnchor".into(),
                    ));
                }
                let qc = Self::decode_qc(&bytes[offset..qc_end])?;
                offset = qc_end;
                let header_binding = if is_v2 {
                    if offset >= bytes.len() {
                        return Err(StorageError::SerializationError(
                            "Tag de header_binding truncado en SHA2".into(),
                        ));
                    }
                    let tag = bytes[offset];
                    offset += 1;
                    match tag {
                        0 => None,
                        1 => {
                            let b_end = offset
                                .checked_add(rots_consensus_types::ShardBlockHeaderBinding::SERIALIZED_LEN)
                                .ok_or_else(|| {
                                    StorageError::SerializationError(
                                        "Overflow en header_binding SHA2".into(),
                                    )
                                })?;
                            if bytes.len() < b_end {
                                return Err(StorageError::SerializationError(
                                    "header_binding truncado en SHA2".into(),
                                ));
                            }
                            let b = rots_consensus_types::ShardBlockHeaderBinding::from_bytes(
                                &bytes[offset..b_end],
                            )
                            .map_err(|e| StorageError::SerializationError(e.to_string()))?;
                            offset = b_end;
                            Some(b)
                        }
                        _ => {
                            return Err(StorageError::SerializationError(
                                "Tag booleano inválido en header_binding SHA2".into(),
                            ));
                        }
                    }
                } else {
                    None
                };
                shard_anchors.push(ShardHeaderAnchor {
                    shard_id,
                    height,
                    view,
                    block_hash,
                    state_root,
                    outgoing_receipts_root,
                    qc,
                    header_binding,
                });
            }
        }

        let mut incoming_receipts = Vec::new();
        if offset < bytes.len() && bytes.len().saturating_sub(offset) >= 8 && &bytes[offset..offset + 4] == b"IRC1" {
            offset += 4;
            let receipt_count = read_u32_le(bytes, &mut offset)? as usize;
            if receipt_count > MAX_INCOMING_RECEIPTS_PER_BLOCK {
                return Err(StorageError::SerializationError(
                    "Cantidad de incoming_receipts excede MAX_INCOMING_RECEIPTS_PER_BLOCK".into(),
                ));
            }
            incoming_receipts.reserve(receipt_count.min(256));
            for _ in 0..receipt_count {
                let (proven, consumed) = ProvenCrossShardReceipt::from_bytes(&bytes[offset..])
                    .map_err(|e| StorageError::SerializationError(e.to_string()))?;
                offset += consumed;
                incoming_receipts.push(proven);
            }
        }

        let mut shard_equivocations = Vec::new();
        if offset < bytes.len() && bytes.len().saturating_sub(offset) >= 8 && &bytes[offset..offset + 4] == b"SEQ1" {
            offset += 4;
            let seq_count = read_u32_le(bytes, &mut offset)? as usize;
            if equivocations.len().saturating_add(seq_count)
                > rots_consensus_types::block::MAX_BLOCK_EQUIVOCATIONS
            {
                return Err(StorageError::SerializationError(
                    "Cantidad total de evidencias de equivocación excede el máximo permitido".into(),
                ));
            }
            shard_equivocations.reserve(seq_count);
            for _ in 0..seq_count {
                let sid = ShardId::new(read_u16_le(bytes, &mut offset)?);
                let mut pair = Vec::with_capacity(2);
                for _ in 0..2 {
                    let block_hash = read_hash512(bytes, &mut offset)?;
                    let view = ViewNumber::new(read_u64_le(bytes, &mut offset)?);
                    let height = BlockHeight::new(read_u64_le(bytes, &mut offset)?);
                    let voter = read_hash512(bytes, &mut offset)?;
                    let sig_len = read_u32_le(bytes, &mut offset)? as usize;
                    if sig_len > 16_384 || bytes.len().saturating_sub(offset) < sig_len {
                        return Err(StorageError::SerializationError(
                            "Firma de voto truncada o excesiva en evidencia multi-shard".into(),
                        ));
                    }
                    let signature = bytes[offset..offset + sig_len].to_vec();
                    offset += sig_len;
                    pair.push(rots_consensus_types::Vote {
                        block_hash,
                        view,
                        height,
                        voter,
                        signature,
                    });
                }
                let v2 = pair.pop().unwrap();
                let v1 = pair.pop().unwrap();
                shard_equivocations.push((sid, v1, v2));
            }
        }

        if offset != bytes.len() {
            return Err(StorageError::SerializationError(
                "Bytes excedentes inesperados al final del bloque".into(),
            ));
        }

        Block::new_sharded_full(
            header,
            transactions,
            equivocations,
            shard_equivocations,
            batch_sig_proof,
            shard_anchors,
            incoming_receipts,
        )
        .map_err(|e| StorageError::SerializationError(e.to_string()))
    }

    /// Serializa un bloque agregado compacto (`CBT1`: Cabecera + Coinbase + `CompactBatchTx[]` + `BatchSignatureProof`).
    pub fn encode_compact_batch_block(
        header: &BlockHeader,
        coinbase_tx: &Transaction,
        compact_txs: &[CompactBatchTx],
        batch_sig_proof: Option<&rots_crypto_zk::BatchSignatureProof>,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(1024 + compact_txs.len() * 64);
        buf.extend_from_slice(b"CBT1");

        let header_bytes = Self::encode_header(header);
        buf.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&header_bytes);

        let cb_bytes = coinbase_tx.to_bytes_with_witness();
        buf.extend_from_slice(&(cb_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&cb_bytes);

        buf.extend_from_slice(&(compact_txs.len() as u32).to_le_bytes());
        for ctx in compact_txs {
            let b = ctx.to_bytes();
            buf.extend_from_slice(&(b.len() as u16).to_le_bytes());
            buf.extend_from_slice(&b);
        }

        if let Some(proof) = batch_sig_proof {
            let proof_bytes = proof.to_bytes();
            buf.extend_from_slice(b"BSG1");
            buf.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&proof_bytes);
        }
        buf
    }

    /// Deserializa un bloque agregado compacto (`CBT1`).
    pub fn decode_compact_batch_block(
        bytes: &[u8],
    ) -> Result<
        (
            BlockHeader,
            Transaction,
            Vec<CompactBatchTx>,
            Option<rots_crypto_zk::BatchSignatureProof>,
        ),
        StorageError,
    > {
        if bytes.len() < 8 || &bytes[0..4] != b"CBT1" {
            return Err(StorageError::SerializationError(
                "Magia CBT1 inválida en bloque compacto".into(),
            ));
        }
        let mut offset = 4usize;
        let header_len = read_u32_le(bytes, &mut offset)? as usize;
        let header_end = offset
            .checked_add(header_len)
            .ok_or_else(|| StorageError::SerializationError("Overflow en cabecera CBT1".into()))?;
        if bytes.len() < header_end {
            return Err(StorageError::SerializationError("Cabecera CBT1 truncada".into()));
        }
        let (header, h_consumed) = Self::decode_header(&bytes[offset..header_end])?;
        if h_consumed != header_len {
            return Err(StorageError::SerializationError(
                "Longitud de cabecera CBT1 inconsistente".into(),
            ));
        }
        offset = header_end;

        let cb_len = read_u32_le(bytes, &mut offset)? as usize;
        let cb_end = offset
            .checked_add(cb_len)
            .ok_or_else(|| StorageError::SerializationError("Overflow en coinbase CBT1".into()))?;
        if bytes.len() < cb_end {
            return Err(StorageError::SerializationError("Coinbase CBT1 truncada".into()));
        }
        let (coinbase_tx, cb_consumed) = Self::decode_transaction(&bytes[offset..cb_end])?;
        if cb_consumed != cb_len {
            return Err(StorageError::SerializationError(
                "Longitud de coinbase CBT1 inconsistente".into(),
            ));
        }
        offset = cb_end;

        let tx_count = read_u32_le(bytes, &mut offset)? as usize;
        if tx_count > 100_000 {
            return Err(StorageError::SerializationError(
                "Conteo de CompactBatchTx excede límite máximo".into(),
            ));
        }
        let mut compact_txs = Vec::with_capacity(tx_count.min(4096));
        for _ in 0..tx_count {
            let len = read_u16_le(bytes, &mut offset)? as usize;
            let end = offset
                .checked_add(len)
                .ok_or_else(|| StorageError::SerializationError("Overflow en CompactBatchTx".into()))?;
            if bytes.len() < end {
                return Err(StorageError::SerializationError("CompactBatchTx truncada".into()));
            }
            let (ctx, consumed) = CompactBatchTx::from_bytes(&bytes[offset..end])
                .map_err(|e| StorageError::SerializationError(e.to_string()))?;
            if consumed != len {
                return Err(StorageError::SerializationError(
                    "Longitud de CompactBatchTx inconsistente".into(),
                ));
            }
            offset = end;
            compact_txs.push(ctx);
        }

        let mut batch_sig_proof = None;
        if offset < bytes.len()
            && bytes.len().saturating_sub(offset) >= 8
            && &bytes[offset..offset + 4] == b"BSG1"
        {
            offset += 4;
            let proof_len = read_u32_le(bytes, &mut offset)? as usize;
            if proof_len > rots_consensus_types::block::MAX_BLOCK_WEIGHT_BYTES
                || bytes.len().saturating_sub(offset) < proof_len
            {
                return Err(StorageError::SerializationError(
                    "BatchSignatureProof truncado en CBT1".into(),
                ));
            }
            let proof = rots_crypto_zk::BatchSignatureProof::from_bytes(
                &bytes[offset..offset + proof_len],
            )
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;
            offset += proof_len;
            batch_sig_proof = Some(proof);
        }

        if offset != bytes.len() {
            return Err(StorageError::SerializationError(
                "Bytes excedentes al final del bloque CBT1".into(),
            ));
        }

        Ok((header, coinbase_tx, compact_txs, batch_sig_proof))
    }
}

#[cfg(test)]
mod sharded_codec_tests {
    use super::*;
    use rots_consensus_types::CrossShardReceipt;
    use rots_crypto_hash::MerkleTree512;
    use rots_tx::CoinbaseBuilder;
    use rots_types::Amount;

    #[test]
    fn test_encode_decode_block_sharded_roundtrip() {
        let cb = CoinbaseBuilder::build(
            BlockHeight::new(5),
            Amount::from_atomic(500),
            Hash512::from_bytes([0x10; 64]),
            b"sharded_cb",
        )
        .unwrap();
        let receipt = CrossShardReceipt {
            source_shard: ShardId(0),
            dest_shard: ShardId(1),
            source_height: BlockHeight::new(4),
            source_tx_id: Hash512::from_bytes([0x21; 64]),
            output_index: 1,
            recipient: Hash512::from_bytes([0x31; 64]),
            amount: Amount::from_atomic(12_345),
            is_coinbase: false,
            is_unbond_request: false,
        };
        let (receipts_root, proven_receipts) =
            CrossShardReceipt::prove_receipts_batch(&[receipt]).unwrap();
        let anchor = ShardHeaderAnchor {
            shard_id: ShardId(1),
            height: BlockHeight::new(4),
            view: ViewNumber::new(4),
            block_hash: Hash512::from_bytes([0x41; 64]),
            state_root: Hash512::from_bytes([0x51; 64]),
            outgoing_receipts_root: receipts_root,
            qc: QuorumCertificate::genesis(),
            header_binding: None,
        };

        let leaves = vec![
            cb.tx_id(),
            anchor.anchor_hash(),
            proven_receipts[0].receipt.receipt_id(),
        ];
        let merkle_root = MerkleTree512::from_leaves(&leaves).unwrap().root();
        let header = BlockHeader {
            parent_hash: Hash512::from_bytes([0x01; 64]),
            height: BlockHeight::new(5),
            view: ViewNumber::new(5),
            tx_merkle_root: merkle_root,
            state_root: Hash512::from_bytes([0x61; 64]),
            timestamp: 1_700_000_000,
            proposer: Hash512::from_bytes([0x71; 64]),
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: vec![0xAA; 16],
            outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
        };

        let block = Block::new_sharded(
            header,
            vec![cb],
            Vec::new(),
            None,
            vec![anchor],
            proven_receipts,
        )
        .expect("crear bloque sharded");
        assert!(block.verify_merkle_root());

        let encoded = StorageCodec::encode_block(&block);
        let decoded = StorageCodec::decode_block(&encoded).expect("decode_block sharded");
        assert!(decoded.verify_merkle_root());
        assert_eq!(block, decoded);
    }
}
