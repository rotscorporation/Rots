//! Almacén y persistencia de instantáneas (snapshots) del estado UTXO con soporte confidencial.

use std::path::{Path, PathBuf};
use rots_crypto_zk::{PedersenCommitment, RangeProof};
use rots_tx::{OutPoint, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{UtxoEntry, UtxoSet};

use crate::atomic_file::AtomicFile;
use crate::error::StorageError;

/// Número mágico identificador de instantánea de UTXO v2 (con soporte para transacciones confidenciales).
pub const UTXO_SNAPSHOT_MAGIC_V2: u32 = 0x55545832; // "UTX2"

/// Tamaño base en bytes de una entrada UTXO explícita en formato v2 (sin compromiso ni range proof):
/// 64 (TxId) + 4 (Index) + 16 (Amount Allianz u128) + 64 (Recipient) + 8 (Height) + 1 (IsCoinbase) + 1 (HasComm) + 1 (HasRp) = 159 bytes.
pub const UTXO_ENTRY_BASE_SIZE_V2: usize = 64 + 4 + 16 + 64 + 8 + 1 + 1 + 1;

/// Tamaño exacto en bytes de una entrada UTXO serializada en formato legado v1 (sin confidencialidad):
/// 64 (TxId) + 4 (Index) + 8 (Amount) + 64 (Recipient) + 8 (Height) + 1 (IsCoinbase) = 149 bytes.
pub const UTXO_ENTRY_SERIALIZED_SIZE: usize = 64 + 4 + 8 + 64 + 8 + 1;

/// Gestor de instantáneas del estado UTXO en disco.
pub struct UtxoStore {
    base_dir: PathBuf,
}

impl UtxoStore {
    pub fn new<P: AsRef<Path>>(base_dir: P) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
        }
    }

    fn snapshot_path(&self) -> PathBuf {
        self.base_dir.join("state").join("utxo_set.snapshot")
    }

    /// Guarda una instantánea completa del conjunto UTXO con integridad BLAKE3-512,
    /// persistiendo tanto UTXOs públicos como confidenciales (compromisos Pedersen y Range Proofs).
    pub fn save_snapshot(&self, utxo_set: &UtxoSet) -> Result<(), StorageError> {
        let count = utxo_set.len();
        let mut buf = Vec::with_capacity(8 + count * UTXO_ENTRY_BASE_SIZE_V2);

        // Cabecera v2
        buf.extend_from_slice(&UTXO_SNAPSHOT_MAGIC_V2.to_le_bytes());
        buf.extend_from_slice(&(count as u32).to_le_bytes());

        for (outpoint, entry) in utxo_set.iter() {
            buf.extend_from_slice(outpoint.tx_id.as_bytes());
            buf.extend_from_slice(&outpoint.index.to_le_bytes());
            buf.extend_from_slice(&entry.output.amount.as_atomic().to_le_bytes());
            buf.extend_from_slice(entry.output.recipient_pubkey_hash.as_bytes());
            buf.extend_from_slice(&entry.block_height.as_u64().to_le_bytes());
            buf.push(if entry.is_coinbase { 1u8 } else { 0u8 });

            // Persistencia de compromiso de Pedersen opcional
            if let Some(ref comm) = entry.output.commitment {
                buf.push(1u8);
                buf.extend_from_slice(&comm.to_bytes());
            } else {
                buf.push(0u8);
            }

            // Persistencia de RangeProof opcional
            if let Some(ref rp) = entry.output.range_proof {
                buf.push(1u8);
                let rp_bytes = rp.to_bytes();
                buf.extend_from_slice(&(rp_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(&rp_bytes);
            } else {
                buf.push(0u8);
            }
        }

        let path = self.snapshot_path();
        AtomicFile::write_with_checksum(path, &buf)
    }

    /// Guarda una instantánea podada (pruned) del conjunto UTXO, omitiendo los bytes de RangeProof.
    ///
    /// Dado que las pruebas de rango de salidas confirmadas ya fueron validadas y no se requieren
    /// para gastar los fondos futuros (solo se requiere el compromiso de Pedersen C), este método
    /// reduce drásticamente el tamaño del archivo en disco manteniendo total interoperabilidad
    /// y preservando idéntico state_root criptográfico.
    pub fn save_snapshot_pruned(&self, utxo_set: &UtxoSet) -> Result<(), StorageError> {
        let mut pruned_set = utxo_set.clone();
        pruned_set.prune_range_proofs();
        self.save_snapshot(&pruned_set)
    }

    /// Carga una instantánea del conjunto UTXO validando checksum y deserializando cada entrada,
    /// soportando formato v2 con confidencialidad y compatibilidad hacia atrás con instantáneas v1.
    pub fn load_snapshot(&self) -> Result<UtxoSet, StorageError> {
        let path = self.snapshot_path();
        if !path.exists() {
            return Ok(UtxoSet::new());
        }

        let raw = AtomicFile::read_with_checksum(path)?;
        if raw.len() < 4 {
            return Ok(UtxoSet::new());
        }

        let mut offset = 0;
        let header_or_count = crate::codec::read_u32_le(&raw, &mut offset)?;
        if header_or_count == UTXO_SNAPSHOT_MAGIC_V2 {
            // Formato v2 con soporte confidencial
            let count = crate::codec::read_u32_le(&raw, &mut offset)? as usize;
            let mut utxo_set = UtxoSet::new();

            for _ in 0..count {
                let tx_id = crate::codec::read_hash512(&raw, &mut offset)?;
                let index = crate::codec::read_u32_le(&raw, &mut offset)?;
                let amount = Amount::from_allianz(crate::codec::read_u128_le(&raw, &mut offset)?);
                let recipient = crate::codec::read_hash512(&raw, &mut offset)?;
                let height = BlockHeight::new(crate::codec::read_u64_le(&raw, &mut offset)?);

                if raw.len() < offset + 2 {
                    return Err(StorageError::SerializationError(
                        "Instantánea UTXO v2 truncada en flags de entrada".into(),
                    ));
                }

                let is_coinbase = raw[offset] == 1;
                offset += 1;

                let has_comm = raw[offset] == 1;
                offset += 1;

                let commitment = if has_comm {
                    if raw.len() < offset + 32 {
                        return Err(StorageError::SerializationError(
                            "Compromiso Pedersen truncado en instantánea UTXO v2".into(),
                        ));
                    }
                    let mut comm_bytes = [0u8; 32];
                    comm_bytes.copy_from_slice(&raw[offset..offset + 32]);
                    offset += 32;
                    Some(
                        PedersenCommitment::from_bytes(&comm_bytes)
                            .map_err(|e| StorageError::SerializationError(e.to_string()))?,
                    )
                } else {
                    None
                };

                if raw.len() < offset + 1 {
                    return Err(StorageError::SerializationError(
                        "Falta indicador de RangeProof en instantánea UTXO v2".into(),
                    ));
                }
                let has_range_proof = raw[offset] == 1;
                offset += 1;

                let range_proof = if has_range_proof {
                    let rp_len = crate::codec::read_u32_le(&raw, &mut offset)? as usize;
                    if raw.len() < offset + rp_len {
                        return Err(StorageError::SerializationError(
                            "Cuerpo de RangeProof truncado en instantánea UTXO v2".into(),
                        ));
                    }
                    let rp = RangeProof::from_bytes(&raw[offset..offset + rp_len])
                        .map_err(|e| StorageError::SerializationError(e.to_string()))?;
                    offset += rp_len;
                    Some(rp)
                } else {
                    None
                };

                let outpoint = OutPoint::new(tx_id, index);
                let output = TxOutput {
                    amount,
                    recipient_pubkey_hash: recipient,
                    commitment,
                    range_proof,
                };
                let entry = if is_coinbase {
                    UtxoEntry::new_coinbase(output, height)
                } else {
                    UtxoEntry::new_regular(output, height)
                };

                utxo_set.insert(outpoint, entry);
            }

            Ok(utxo_set)
        } else {
            // Formato v1 legado (entradas fijas de 149 bytes)
            let count = header_or_count as usize;
            let expected_min_len = 4 + count * UTXO_ENTRY_SERIALIZED_SIZE;
            if raw.len() < expected_min_len {
                return Err(StorageError::SerializationError(format!(
                    "Instantánea de UTXO legada truncada: se esperaban al menos {} bytes pero hay {}",
                    expected_min_len,
                    raw.len()
                )));
            }

            let mut utxo_set = UtxoSet::new();
            let mut offset = 4;

            for _ in 0..count {
                let tx_id = crate::codec::read_hash512(&raw, &mut offset)?;
                let index = crate::codec::read_u32_le(&raw, &mut offset)?;
                let amount = Amount::from_allianz(crate::codec::read_u128_le(&raw, &mut offset)?);
                let recipient = crate::codec::read_hash512(&raw, &mut offset)?;
                let height = BlockHeight::new(crate::codec::read_u64_le(&raw, &mut offset)?);

                if raw.len() < offset + 1 {
                    return Err(StorageError::SerializationError(
                        "Falta flag coinbase en instantánea UTXO v1".into(),
                    ));
                }
                let is_coinbase = raw[offset] == 1;
                offset += 1;

                let outpoint = OutPoint::new(tx_id, index);
                let entry = if is_coinbase {
                    UtxoEntry::new_coinbase(TxOutput::new(amount, recipient), height)
                } else {
                    UtxoEntry::new_regular(TxOutput::new(amount, recipient), height)
                };

                utxo_set.insert(outpoint, entry);
            }

            Ok(utxo_set)
        }
    }
}
