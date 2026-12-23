//! Formato de transacción compacta por índice numérico (`CompactBatchTx`) para bloques
//! agregados mediante STARK (`BatchSigAir`), reduciendo de ~247 B a ~35–85 B por transacción.
//!
//! Seguridad: 100 % intacta. Es una codificación determinista de referencias de estado; al validar
//! el bloque, cada `CompactBatchTx` se resuelve a su `Transaction` canónica exacta (mismo `tx_id`
//! y mismo `sighash`) antes de verificar `BatchSigAir::verify`.

use rots_crypto_hash::Hash512;

use crate::error::TxError;

/// Referencia compacta a una salida UTXO por su posición determinista en la cadena:
/// - Modo `Monolithic` (`shard_id == 0`): 7 bytes `(block_height: u32, tx_idx: u16, out_idx: u8)`.
/// - Modo `Sharded` (`shard_id > 0` / v2): 8 bytes `(block_height: u32, tx_idx: u16, out_idx: u8, shard_id: u8)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompactInputRef {
    pub block_height: u32,
    pub tx_idx: u16,
    pub out_idx: u8,
    pub shard_id: u8,
}

impl CompactInputRef {
    /// Longitud serializada en modo `Monolithic` (v1, 7 bytes).
    pub const SERIALIZED_LEN: usize = 7;
    /// Longitud serializada en modo `Sharded` (v2, 8 bytes con `shard_id`).
    pub const SERIALIZED_LEN_V2: usize = 8;

    #[inline]
    pub const fn new(block_height: u32, tx_idx: u16, out_idx: u8) -> Self {
        Self {
            block_height,
            tx_idx,
            out_idx,
            shard_id: 0,
        }
    }

    #[inline]
    pub const fn new_in_shard(shard_id: u8, block_height: u32, tx_idx: u16, out_idx: u8) -> Self {
        Self {
            block_height,
            tx_idx,
            out_idx,
            shard_id,
        }
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; Self::SERIALIZED_LEN] {
        let mut out = [0u8; Self::SERIALIZED_LEN];
        out[0..4].copy_from_slice(&self.block_height.to_le_bytes());
        out[4..6].copy_from_slice(&self.tx_idx.to_le_bytes());
        out[6] = self.out_idx;
        out
    }

    /// Serialización v2 (8 bytes) incluyendo `shard_id: u8` cuando `active_shards > 1`.
    #[inline]
    pub fn to_bytes_v2(&self) -> [u8; Self::SERIALIZED_LEN_V2] {
        let mut out = [0u8; Self::SERIALIZED_LEN_V2];
        out[0..4].copy_from_slice(&self.block_height.to_le_bytes());
        out[4..6].copy_from_slice(&self.tx_idx.to_le_bytes());
        out[6] = self.out_idx;
        out[7] = self.shard_id;
        out
    }

    #[inline]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TxError> {
        if bytes.len() < Self::SERIALIZED_LEN {
            return Err(TxError::SerializationError(
                "CompactInputRef truncado (se esperan 7 bytes)".into(),
            ));
        }
        let block_height = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let tx_idx = u16::from_le_bytes(bytes[4..6].try_into().unwrap());
        let out_idx = bytes[6];
        Ok(Self {
            block_height,
            tx_idx,
            out_idx,
            shard_id: 0,
        })
    }

    /// Deserialización v2 (8 bytes) incluyendo `shard_id: u8`.
    #[inline]
    pub fn from_bytes_v2(bytes: &[u8]) -> Result<Self, TxError> {
        if bytes.len() < Self::SERIALIZED_LEN_V2 {
            return Err(TxError::SerializationError(
                "CompactInputRef v2 truncado (se esperan 8 bytes)".into(),
            ));
        }
        let block_height = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let tx_idx = u16::from_le_bytes(bytes[4..6].try_into().unwrap());
        let out_idx = bytes[6];
        let shard_id = bytes[7];
        Ok(Self {
            block_height,
            tx_idx,
            out_idx,
            shard_id,
        })
    }
}

/// Destinatario en formato compacto: índice numérico `AccountId(u64)` si la cuenta ya existe
/// en el estado, o dirección completa `Hash512` (64 B) si es una cuenta nueva.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CompactRecipient {
    AccountId(u64),
    FullAddress(Hash512),
}

/// Transacción compacta para lote STARK (`~35–85 B` según varints y si el destinatario está indexado).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactBatchTx {
    /// Referencia de 7 bytes al UTXO gastado `(height, tx_idx, out_idx)`.
    pub input_ref: CompactInputRef,
    /// Índice numérico de cuenta del emisor (resuelve `XmssPublicKey` de 49 B desde el estado).
    pub sender_account_id: u64,
    /// Índice de hoja XMSS consumido (`0 .. 2^height - 1`).
    pub leaf_index: u32,
    /// Nonce de *grinding* Target-Sum (`leanSig`).
    pub msg_nonce: u32,
    /// Destinatario del pago principal (índice `AccountId` o `Hash512` completo si es cuenta nueva).
    pub recipient: CompactRecipient,
    /// Monto transferido al destinatario (en unidades atómicas).
    pub amount: u128,
    /// Comisión pagada al validador (en unidades atómicas).
    pub fee: u128,
    /// Si es `true`, el remanente `input_amount - amount - fee` genera una 2ª salida de cambio al emisor.
    pub has_change: bool,
    /// `lock_time` de la transacción (habitualmente 0; omitido en serialización si es 0).
    pub lock_time: u64,
}

const FLAG_HAS_CHANGE: u8 = 0x01;
const FLAG_RECIPIENT_FULL_HASH: u8 = 0x02;
const FLAG_HAS_LOCK_TIME: u8 = 0x04;
const FLAG_HAS_SHARD_ID: u8 = 0x08;

#[inline]
fn write_varint_u64(buf: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if val == 0 {
            break;
        }
    }
}

#[inline]
fn read_varint_u64(bytes: &[u8], offset: &mut usize) -> Result<u64, TxError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        if *offset >= bytes.len() {
            return Err(TxError::SerializationError("Varint u64 truncado".into()));
        }
        let byte = bytes[*offset];
        *offset += 1;
        if shift >= 64 || (shift == 63 && byte > 1) {
            return Err(TxError::SerializationError("Overflow en varint u64".into()));
        }
        result |= ((byte & 0x7F) as u64) << shift;
        if (byte & 0x80) == 0 {
            if shift > 0 && byte == 0 {
                return Err(TxError::SerializationError(
                    "Varint u64 no canónico (sobre-codificado)".into(),
                ));
            }
            return Ok(result);
        }
        shift += 7;
    }
}

#[inline]
fn write_varint_u128(buf: &mut Vec<u8>, mut val: u128) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if val == 0 {
            break;
        }
    }
}

#[inline]
fn read_varint_u128(bytes: &[u8], offset: &mut usize) -> Result<u128, TxError> {
    let mut result: u128 = 0;
    let mut shift: u32 = 0;
    loop {
        if *offset >= bytes.len() {
            return Err(TxError::SerializationError("Varint u128 truncado".into()));
        }
        let byte = bytes[*offset];
        *offset += 1;
        if shift >= 128 || (shift == 126 && byte > 3) {
            return Err(TxError::SerializationError("Overflow en varint u128".into()));
        }
        result |= ((byte & 0x7F) as u128) << shift;
        if (byte & 0x80) == 0 {
            if shift > 0 && byte == 0 {
                return Err(TxError::SerializationError(
                    "Varint u128 no canónico (sobre-codificado)".into(),
                ));
            }
            return Ok(result);
        }
        shift += 7;
    }
}

impl CompactBatchTx {
    /// Serializa `CompactBatchTx` en formato binario compacto (~35–85 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(48);
        let mut flags = 0u8;
        if self.has_change {
            flags |= FLAG_HAS_CHANGE;
        }
        if matches!(self.recipient, CompactRecipient::FullAddress(_)) {
            flags |= FLAG_RECIPIENT_FULL_HASH;
        }
        if self.lock_time != 0 {
            flags |= FLAG_HAS_LOCK_TIME;
        }
        if self.input_ref.shard_id != 0 {
            flags |= FLAG_HAS_SHARD_ID;
        }
        buf.push(flags);
        if self.input_ref.shard_id != 0 {
            buf.extend_from_slice(&self.input_ref.to_bytes_v2());
        } else {
            buf.extend_from_slice(&self.input_ref.to_bytes());
        }
        write_varint_u64(&mut buf, self.sender_account_id);
        write_varint_u64(&mut buf, self.leaf_index as u64);
        write_varint_u64(&mut buf, self.msg_nonce as u64);
        match self.recipient {
            CompactRecipient::AccountId(id) => write_varint_u64(&mut buf, id),
            CompactRecipient::FullAddress(hash) => buf.extend_from_slice(hash.as_bytes()),
        }
        write_varint_u128(&mut buf, self.amount);
        write_varint_u128(&mut buf, self.fee);
        if self.lock_time != 0 {
            write_varint_u64(&mut buf, self.lock_time);
        }
        buf
    }

    /// Deserializa `CompactBatchTx` devolviendo `(tx, bytes_consumidos)`.
    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, usize), TxError> {
        if bytes.len() < 1 + CompactInputRef::SERIALIZED_LEN {
            return Err(TxError::SerializationError("CompactBatchTx truncada".into()));
        }
        let mut offset = 0usize;
        let flags = bytes[offset];
        offset += 1;
        if (flags
            & !(FLAG_HAS_CHANGE
                | FLAG_RECIPIENT_FULL_HASH
                | FLAG_HAS_LOCK_TIME
                | FLAG_HAS_SHARD_ID))
            != 0
        {
            return Err(TxError::SerializationError(
                "Flags desconocidos en CompactBatchTx".into(),
            ));
        }

        let input_ref = if (flags & FLAG_HAS_SHARD_ID) != 0 {
            let r = CompactInputRef::from_bytes_v2(&bytes[offset..])?;
            if r.shard_id == 0 {
                return Err(TxError::SerializationError(
                    "FLAG_HAS_SHARD_ID activo con shard_id=0 no canónico".into(),
                ));
            }
            offset += CompactInputRef::SERIALIZED_LEN_V2;
            r
        } else {
            let r = CompactInputRef::from_bytes(&bytes[offset..])?;
            offset += CompactInputRef::SERIALIZED_LEN;
            r
        };

        let sender_account_id = read_varint_u64(bytes, &mut offset)?;
        let leaf_index_u64 = read_varint_u64(bytes, &mut offset)?;
        let leaf_index = u32::try_from(leaf_index_u64)
            .map_err(|_| TxError::SerializationError("leaf_index excede u32".into()))?;
        let msg_nonce_u64 = read_varint_u64(bytes, &mut offset)?;
        let msg_nonce = u32::try_from(msg_nonce_u64)
            .map_err(|_| TxError::SerializationError("msg_nonce excede u32".into()))?;

        let recipient = if (flags & FLAG_RECIPIENT_FULL_HASH) != 0 {
            if bytes.len().saturating_sub(offset) < 64 {
                return Err(TxError::SerializationError(
                    "Dirección completa truncada en CompactBatchTx".into(),
                ));
            }
            let raw: [u8; 64] = bytes[offset..offset + 64].try_into().unwrap();
            offset += 64;
            CompactRecipient::FullAddress(Hash512::from_bytes(raw))
        } else {
            CompactRecipient::AccountId(read_varint_u64(bytes, &mut offset)?)
        };

        let amount = read_varint_u128(bytes, &mut offset)?;
        let fee = read_varint_u128(bytes, &mut offset)?;
        let lock_time = if (flags & FLAG_HAS_LOCK_TIME) != 0 {
            let lt = read_varint_u64(bytes, &mut offset)?;
            if lt == 0 {
                return Err(TxError::SerializationError(
                    "FLAG_HAS_LOCK_TIME activo con lock_time=0 no canónico".into(),
                ));
            }
            lt
        } else {
            0
        };

        Ok((
            Self {
                input_ref,
                sender_account_id,
                leaf_index,
                msg_nonce,
                recipient,
                amount,
                fee,
                has_change: (flags & FLAG_HAS_CHANGE) != 0,
                lock_time,
            },
            offset,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compact_input_ref_v1_monolithic_and_v2_sharded_roundtrip() {
        // Monolithic (shard_id == 0): 7 bytes
        let r0 = CompactInputRef::new(12345, 7, 1);
        assert_eq!(r0.shard_id, 0);
        let b0 = r0.to_bytes();
        assert_eq!(b0.len(), 7);
        assert_eq!(CompactInputRef::from_bytes(&b0).unwrap(), r0);

        // Sharded (shard_id == 3): 8 bytes
        let r3 = CompactInputRef::new_in_shard(3, 12345, 7, 1);
        let b3 = r3.to_bytes_v2();
        assert_eq!(b3.len(), 8);
        assert_eq!(CompactInputRef::from_bytes_v2(&b3).unwrap(), r3);

        // CompactBatchTx: 0 overhead en Monolithic, 1 byte extra cuando shard_id > 0
        let tx0 = CompactBatchTx {
            input_ref: r0,
            sender_account_id: 42,
            leaf_index: 1,
            msg_nonce: 9,
            recipient: CompactRecipient::AccountId(7),
            amount: 1000,
            fee: 10,
            has_change: true,
            lock_time: 0,
        };
        let mut tx3 = tx0.clone();
        tx3.input_ref = r3;

        let enc0 = tx0.to_bytes();
        let enc3 = tx3.to_bytes();
        assert_eq!(enc3.len(), enc0.len() + 1);
        assert_eq!(CompactBatchTx::from_bytes(&enc0).unwrap().0, tx0);
        assert_eq!(CompactBatchTx::from_bytes(&enc3).unwrap().0, tx3);
    }
}
