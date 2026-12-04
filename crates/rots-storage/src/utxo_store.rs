//! Almacén y persistencia de instantáneas (snapshots) deterministas del estado UTXO con WAL crash-safe.

use std::io::Write;
use std::path::{Path, PathBuf};
use rots_consensus_types::Block;
use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_zk::{PedersenCommitment, PqcNullifier, RangeProof};
use rots_tx::{OutPoint, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{UtxoEntry, UtxoSet};

use crate::atomic_file::AtomicFile;
use crate::codec::StorageCodec;
use crate::error::StorageError;

/// Número mágico identificador de instantánea de UTXO v3 (determinista, con snapshot_height, campos PQC y leaf_owners).
pub const UTXO_SNAPSHOT_MAGIC_V3: u32 = 0x55545833; // "UTX3"

/// Número mágico identificador de instantánea de UTXO v2 (retrocompatibilidad).
pub const UTXO_SNAPSHOT_MAGIC_V2: u32 = 0x55545832; // "UTX2"

/// Número mágico para cada registro del diario incremental WAL legado (`UWL1`).
pub const UTXO_WAL_MAGIC: [u8; 4] = *b"UWL1";

/// Número mágico para cada registro del diario incremental WAL v2 (`UWL2`, incluye `recycled_portion`).
pub const UTXO_WAL_MAGIC_V2: [u8; 4] = *b"UWL2";

/// Intervalo de compactación automática del WAL hacia el snapshot completo (bloques).
pub const UTXO_WAL_COMPACT_INTERVAL: u64 = 100;

/// Tamaño base en bytes de una entrada UTXO explícita en formato v2.
pub const UTXO_ENTRY_BASE_SIZE_V2: usize = 64 + 4 + 16 + 64 + 8 + 1 + 1 + 1;

/// Tamaño exacto en bytes de una entrada UTXO serializada en formato legado v1.
pub const UTXO_ENTRY_SERIALIZED_SIZE: usize = 64 + 4 + 8 + 64 + 8 + 1;

const MAX_SNAPSHOT_ENTRIES: usize = 5_000_000;

/// Gestor de instantáneas deterministas del estado UTXO en disco.
pub struct UtxoStore {
    base_dir: PathBuf,
}

impl UtxoStore {
    pub fn new<P: AsRef<Path>>(base_dir: P) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
        }
    }

    pub(crate) fn snapshot_path(&self) -> PathBuf {
        self.base_dir.join("state").join("utxo_set.snapshot")
    }

    pub(crate) fn wal_path(&self) -> PathBuf {
        self.base_dir.join("state").join("utxo.wal")
    }

    /// Serializa un `UtxoSet` a bytes canónicos deterministas en formato v3 (sin tocar disco).
    pub fn encode_snapshot_bytes(
        utxo_set: &UtxoSet,
        snapshot_height: u64,
    ) -> Result<Vec<u8>, StorageError> {
        let count = u32::try_from(utxo_set.len()).map_err(|_| {
            StorageError::SerializationError("Conteo de UTXOs excede u32".into())
        })?;
        let mut buf = Vec::with_capacity(16 + (count as usize) * UTXO_ENTRY_BASE_SIZE_V2);

        // Cabecera v3: Magic (4B) + snapshot_height (8B) + count (4B)
        buf.extend_from_slice(&UTXO_SNAPSHOT_MAGIC_V3.to_le_bytes());
        buf.extend_from_slice(&snapshot_height.to_le_bytes());
        buf.extend_from_slice(&count.to_le_bytes());

        // Orden determinista por (tx_id, index)
        let mut sorted_entries: Vec<(&OutPoint, &UtxoEntry)> = utxo_set.iter().collect();
        sorted_entries.sort_unstable_by(|(a, _), (b, _)| {
            a.tx_id.as_bytes().cmp(b.tx_id.as_bytes()).then(a.index.cmp(&b.index))
        });

        for (outpoint, entry) in sorted_entries {
            buf.extend_from_slice(outpoint.tx_id.as_bytes());
            buf.extend_from_slice(&outpoint.index.to_le_bytes());
            buf.extend_from_slice(&entry.output.amount.as_atomic().to_le_bytes());
            buf.extend_from_slice(entry.output.recipient_pubkey_hash.as_bytes());
            buf.extend_from_slice(&entry.block_height.as_u64().to_le_bytes());
            buf.push(if entry.is_coinbase { 1u8 } else { 0u8 });

            if let Some(ref comm) = entry.output.commitment {
                buf.push(1u8);
                buf.extend_from_slice(&comm.to_bytes());
            } else {
                buf.push(0u8);
            }

            if let Some(ref rp) = entry.output.range_proof {
                buf.push(1u8);
                let rp_bytes = rp.to_bytes();
                let rp_len = u32::try_from(rp_bytes.len()).map_err(|_| {
                    StorageError::SerializationError("RangeProof excede u32".into())
                })?;
                buf.extend_from_slice(&rp_len.to_le_bytes());
                buf.extend_from_slice(&rp_bytes);
            } else {
                buf.push(0u8);
            }

            // Campos PQC completos (evita pérdida silenciosa al reiniciar)
            if let Some(ref kem) = entry.output.kem_ciphertext {
                buf.push(1u8);
                let kem_len = u32::try_from(kem.len()).map_err(|_| {
                    StorageError::SerializationError("kem_ciphertext excede u32".into())
                })?;
                buf.extend_from_slice(&kem_len.to_le_bytes());
                buf.extend_from_slice(kem);
            } else {
                buf.push(0u8);
            }

            if let Some(ref pqc_comm) = entry.output.pqc_commitment {
                buf.push(1u8);
                buf.extend_from_slice(pqc_comm.as_bytes());
            } else {
                buf.push(0u8);
            }

            if let Some(ref payload) = entry.output.encrypted_payload {
                buf.push(1u8);
                let p_len = u32::try_from(payload.len()).map_err(|_| {
                    StorageError::SerializationError("encrypted_payload excede u32".into())
                })?;
                buf.extend_from_slice(&p_len.to_le_bytes());
                buf.extend_from_slice(payload);
            } else {
                buf.push(0u8);
            }
        }

        // NullifierSet ordenado determinísticamente
        let mut sorted_nullifiers: Vec<&PqcNullifier> = utxo_set.nullifier_set().iter().collect();
        sorted_nullifiers.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let nullifier_count = u32::try_from(sorted_nullifiers.len()).map_err(|_| {
            StorageError::SerializationError("Conteo de nullifiers excede u32".into())
        })?;
        buf.extend_from_slice(&nullifier_count.to_le_bytes());
        for nullifier in sorted_nullifiers {
            buf.extend_from_slice(nullifier.as_bytes());
        }

        // Hojas del CommitmentTree (orden secuencial)
        let leaves = utxo_set.commitment_tree().leaves();
        let leaves_count = u32::try_from(leaves.len()).map_err(|_| {
            StorageError::SerializationError("Conteo de hojas excede u32".into())
        })?;
        buf.extend_from_slice(&leaves_count.to_le_bytes());
        for leaf in leaves {
            buf.extend_from_slice(leaf.as_bytes());
        }

        // leaf_commitments homomórficos
        let leaf_comms = utxo_set.leaf_commitments();
        let comms_count = u32::try_from(leaf_comms.len()).map_err(|_| {
            StorageError::SerializationError("Conteo de leaf_commitments excede u32".into())
        })?;
        buf.extend_from_slice(&comms_count.to_le_bytes());
        for comm in leaf_comms {
            buf.extend_from_slice(&comm.to_bytes());
        }

        // spent_leaf_indices ordenados determinísticamente
        let mut sorted_spent: Vec<u64> = utxo_set.spent_leaf_indices().iter().copied().collect();
        sorted_spent.sort_unstable();
        let spent_leaves_count = u32::try_from(sorted_spent.len()).map_err(|_| {
            StorageError::SerializationError("Conteo de spent_leaf_indices excede u32".into())
        })?;
        buf.extend_from_slice(&spent_leaves_count.to_le_bytes());
        for idx in sorted_spent {
            buf.extend_from_slice(&idx.to_le_bytes());
        }

        // leaf_owners sincronizados 1:1 con el acumulador (propiedad criptográfica PQC)
        let leaf_owners = utxo_set.leaf_owners();
        let owners_count = u32::try_from(leaf_owners.len()).map_err(|_| {
            StorageError::SerializationError("Conteo de leaf_owners excede u32".into())
        })?;
        buf.extend_from_slice(&owners_count.to_le_bytes());
        for owner in leaf_owners {
            buf.extend_from_slice(owner.as_bytes());
        }

        Ok(buf)
    }

    /// Decodifica y valida íntegramente un payload de snapshot en memoria (sin tocar disco).
    /// Retorna `(UtxoSet, snapshot_height)`.
    pub fn decode_snapshot_bytes(raw: &[u8]) -> Result<(UtxoSet, u64), StorageError> {
        if raw.len() < 4 {
            return Err(StorageError::SerializationError(
                "Instantánea UTXO corrupta o truncada (< 4 bytes)".into(),
            ));
        }

        let mut offset = 0usize;
        let magic_or_count = crate::codec::read_u32_le(raw, &mut offset)?;

        if magic_or_count == UTXO_SNAPSHOT_MAGIC_V3 || magic_or_count == UTXO_SNAPSHOT_MAGIC_V2 {
            let is_v3 = magic_or_count == UTXO_SNAPSHOT_MAGIC_V3;
            let snapshot_height = if is_v3 {
                crate::codec::read_u64_le(raw, &mut offset)?
            } else {
                0
            };
            let count = crate::codec::read_u32_le(raw, &mut offset)? as usize;
            if count > MAX_SNAPSHOT_ENTRIES {
                return Err(StorageError::SerializationError(
                    "Conteo de entradas UTXO excede máximo permitido".into(),
                ));
            }
            let mut utxo_set = UtxoSet::new();

            for _ in 0..count {
                let tx_id = crate::codec::read_hash512(raw, &mut offset)?;
                let index = crate::codec::read_u32_le(raw, &mut offset)?;
                let amount = Amount::from_allianz(crate::codec::read_u128_le(raw, &mut offset)?);
                let recipient = crate::codec::read_hash512(raw, &mut offset)?;
                let height = BlockHeight::new(crate::codec::read_u64_le(raw, &mut offset)?);

                if raw.len() < offset + 2 {
                    return Err(StorageError::SerializationError(
                        "Instantánea UTXO truncada en flags de entrada".into(),
                    ));
                }
                let is_coinbase = raw[offset] == 1;
                offset += 1;
                let has_comm = raw[offset] == 1;
                offset += 1;

                let commitment = if has_comm {
                    let end = offset.checked_add(64).ok_or_else(|| {
                        StorageError::SerializationError("Desbordamiento en compromiso ZK".into())
                    })?;
                    if raw.len() < end {
                        return Err(StorageError::SerializationError(
                            "Compromiso ZK truncado en instantánea UTXO".into(),
                        ));
                    }
                    let comm = PedersenCommitment::from_bytes(&raw[offset..end])
                        .map_err(|e| StorageError::SerializationError(e.to_string()))?;
                    offset = end;
                    Some(comm)
                } else {
                    None
                };

                if raw.len() < offset + 1 {
                    return Err(StorageError::SerializationError(
                        "Falta indicador de RangeProof en instantánea UTXO".into(),
                    ));
                }
                let has_range_proof = raw[offset] == 1;
                offset += 1;

                let range_proof = if has_range_proof {
                    let rp_len = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                    let rp_end = offset.checked_add(rp_len).ok_or_else(|| {
                        StorageError::SerializationError("Desbordamiento en RangeProof".into())
                    })?;
                    if raw.len() < rp_end {
                        return Err(StorageError::SerializationError(
                            "Cuerpo de RangeProof truncado en instantánea UTXO".into(),
                        ));
                    }
                    let rp = RangeProof::from_bytes(&raw[offset..rp_end])
                        .map_err(|e| StorageError::SerializationError(e.to_string()))?;
                    offset = rp_end;
                    Some(rp)
                } else {
                    None
                };

                let (kem_ciphertext, pqc_commitment, encrypted_payload) = if is_v3 {
                    if raw.len() < offset + 1 {
                        return Err(StorageError::SerializationError("Falta flag kem".into()));
                    }
                    let has_kem = raw[offset] == 1;
                    offset += 1;
                    let kem = if has_kem {
                        let klen = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                        let kend = offset.checked_add(klen).ok_or_else(|| {
                            StorageError::SerializationError("Desbordamiento en kem".into())
                        })?;
                        if klen > 4096 || raw.len() < kend {
                            return Err(StorageError::SerializationError("kem truncado".into()));
                        }
                        let v = raw[offset..kend].to_vec();
                        offset = kend;
                        Some(v)
                    } else {
                        None
                    };

                    if raw.len() < offset + 1 {
                        return Err(StorageError::SerializationError(
                            "Falta flag pqc_commitment".into(),
                        ));
                    }
                    let has_pqc = raw[offset] == 1;
                    offset += 1;
                    let pqc = if has_pqc {
                        Some(crate::codec::read_hash512(raw, &mut offset)?)
                    } else {
                        None
                    };

                    if raw.len() < offset + 1 {
                        return Err(StorageError::SerializationError("Falta flag payload".into()));
                    }
                    let has_pay = raw[offset] == 1;
                    offset += 1;
                    let pay = if has_pay {
                        let plen = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                        let pend = offset.checked_add(plen).ok_or_else(|| {
                            StorageError::SerializationError("Desbordamiento en payload".into())
                        })?;
                        if plen > 4096 || raw.len() < pend {
                            return Err(StorageError::SerializationError("payload truncado".into()));
                        }
                        let v = raw[offset..pend].to_vec();
                        offset = pend;
                        Some(v)
                    } else {
                        None
                    };
                    (kem, pqc, pay)
                } else {
                    (None, None, None)
                };

                let outpoint = OutPoint::new(tx_id, index);
                let output = TxOutput {
                    amount,
                    recipient_pubkey_hash: recipient,
                    commitment,
                    range_proof,
                    kem_ciphertext,
                    pqc_commitment,
                    encrypted_payload,
                };
                let entry = if is_coinbase {
                    UtxoEntry::new_coinbase(output, height)
                } else {
                    UtxoEntry::new_regular(output, height)
                };
                utxo_set.insert(outpoint, entry);
            }

            if offset + 4 <= raw.len() {
                let nullifier_count = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                if nullifier_count > MAX_SNAPSHOT_ENTRIES {
                    return Err(StorageError::SerializationError("Demasiados nullifiers".into()));
                }
                for _ in 0..nullifier_count {
                    let nullifier_hash = crate::codec::read_hash512(raw, &mut offset)?;
                    let nullifier = PqcNullifier::from_bytes(*nullifier_hash.as_bytes());
                    let _ = utxo_set.nullifier_set_mut().mark_spent(nullifier);
                }
            }

            if offset + 4 <= raw.len() {
                let leaves_count = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                if leaves_count > MAX_SNAPSHOT_ENTRIES {
                    return Err(StorageError::SerializationError("Demasiadas hojas".into()));
                }
                for _ in 0..leaves_count {
                    let leaf = crate::codec::read_hash512(raw, &mut offset)?;
                    utxo_set
                        .commitment_tree_mut()
                        .append(leaf)
                        .map_err(|e| {
                            StorageError::SerializationError(format!(
                                "Error restaurando CommitmentTree: {e}"
                            ))
                        })?;
                }
            }

            if offset + 4 <= raw.len() {
                let comms_count = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                if comms_count > MAX_SNAPSHOT_ENTRIES {
                    return Err(StorageError::SerializationError(
                        "Demasiados leaf_commitments".into(),
                    ));
                }
                for _ in 0..comms_count {
                    let end = offset.checked_add(64).ok_or_else(|| {
                        StorageError::SerializationError("Desbordamiento en leaf_commitments".into())
                    })?;
                    if end > raw.len() {
                        return Err(StorageError::SerializationError(
                            "Instantánea UTXO corrupta: leaf_commitments truncados".into(),
                        ));
                    }
                    let comm = PedersenCommitment::from_bytes(&raw[offset..end]).map_err(|e| {
                        StorageError::SerializationError(format!(
                            "Compromiso Pedersen inválido en snapshot UTXO: {e}"
                        ))
                    })?;
                    offset = end;
                    utxo_set.append_leaf_commitment(comm);
                }
            }

            if offset + 4 <= raw.len() {
                let spent_count = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                if spent_count > MAX_SNAPSHOT_ENTRIES {
                    return Err(StorageError::SerializationError(
                        "Demasiados spent_leaf_indices".into(),
                    ));
                }
                for _ in 0..spent_count {
                    let idx = crate::codec::read_u64_le(raw, &mut offset)?;
                    utxo_set.mark_leaf_spent(idx);
                }
            }

            if is_v3 && offset + 4 <= raw.len() {
                let owners_count = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                if owners_count > MAX_SNAPSHOT_ENTRIES {
                    return Err(StorageError::SerializationError(
                        "Demasiados leaf_owners".into(),
                    ));
                }
                for _ in 0..owners_count {
                    let owner: Hash512 = crate::codec::read_hash512(raw, &mut offset)?;
                    utxo_set.append_leaf_owner(owner);
                }
            }

            if is_v3 && offset != raw.len() {
                return Err(StorageError::SerializationError(
                    "Bytes residuales en instantánea UTXO v3".into(),
                ));
            }

            Ok((utxo_set, snapshot_height))
        } else {
            // Formato v1 legado
            let count = magic_or_count as usize;
            let expected_min_len = count
                .checked_mul(UTXO_ENTRY_SERIALIZED_SIZE)
                .and_then(|n| n.checked_add(4))
                .ok_or_else(|| {
                    StorageError::SerializationError(
                        "Desbordamiento de tamaño en instantánea UTXO v1".into(),
                    )
                })?;
            if raw.len() < expected_min_len {
                return Err(StorageError::SerializationError(format!(
                    "Instantánea de UTXO legada truncada: esperados >= {}, encontrados {}",
                    expected_min_len,
                    raw.len()
                )));
            }

            let mut utxo_set = UtxoSet::new();
            let mut offset = 4;
            for _ in 0..count {
                let tx_id = crate::codec::read_hash512(raw, &mut offset)?;
                let index = crate::codec::read_u32_le(raw, &mut offset)?;
                let amount =
                    Amount::from_allianz(crate::codec::read_u64_le(raw, &mut offset)? as u128);
                let recipient = crate::codec::read_hash512(raw, &mut offset)?;
                let height = BlockHeight::new(crate::codec::read_u64_le(raw, &mut offset)?);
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

            Ok((utxo_set, 0))
        }
    }

    /// Guarda una instantánea completa determinista del conjunto UTXO con altura opcional.
    pub fn save_snapshot(&self, utxo_set: &UtxoSet) -> Result<(), StorageError> {
        self.save_snapshot_at_height(utxo_set, 0)
    }

    /// Guarda una instantánea completa determinista registrando `snapshot_height` para crash-safe WAL replay.
    pub fn save_snapshot_at_height(
        &self,
        utxo_set: &UtxoSet,
        snapshot_height: u64,
    ) -> Result<(), StorageError> {
        let buf = Self::encode_snapshot_bytes(utxo_set, snapshot_height)?;
        let path = self.snapshot_path();
        AtomicFile::write_with_checksum(path, &buf)?;
        let wal = self.wal_path();
        if wal.exists() {
            let _ = std::fs::remove_file(wal);
        }
        Ok(())
    }

    /// Añade un bloque finalizado al diario incremental WAL (`utxo.wal`) en formato v2 con `recycled_portion`.
    pub fn append_block_wal(&self, block: &Block) -> Result<(), StorageError> {
        self.append_block_wal_with_recycling(block, Amount::ZERO)
    }

    /// Añade un bloque finalizado al WAL incluyendo la cuota de recompensas recicladas aplicada.
    pub fn append_block_wal_with_recycling(
        &self,
        block: &Block,
        recycled_portion: Amount,
    ) -> Result<(), StorageError> {
        let wal_path = self.wal_path();
        if let Some(parent) = wal_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let block_bytes = StorageCodec::encode_block(block);
        let len_u32 = u32::try_from(block_bytes.len()).map_err(|_| {
            StorageError::SerializationError("Bloque excede u32 para registro WAL".into())
        })?;
        // Formato UWL2: magic(4) + height(8) + recycled_u128(16) + block_len(4) + block_bytes + checksum(64)
        let mut record = Vec::with_capacity(4 + 8 + 16 + 4 + block_bytes.len() + 64);
        record.extend_from_slice(&UTXO_WAL_MAGIC_V2);
        record.extend_from_slice(&block.header.height.as_u64().to_le_bytes());
        record.extend_from_slice(&recycled_portion.as_atomic().to_le_bytes());
        record.extend_from_slice(&len_u32.to_le_bytes());
        record.extend_from_slice(&block_bytes);
        let checksum = hash512(&record);
        record.extend_from_slice(checksum.as_bytes());

        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&wal_path)?;
        file.write_all(&record)?;
        file.sync_all()?;
        Ok(())
    }

    /// Guarda una instantánea podada (pruned) del conjunto UTXO, omitiendo los bytes de RangeProof.
    pub fn save_snapshot_pruned(&self, utxo_set: &UtxoSet) -> Result<(), StorageError> {
        let mut pruned_set = utxo_set.clone();
        pruned_set.prune_range_proofs();
        self.save_snapshot(&pruned_set)
    }

    /// Carga la instantánea UTXO desde disco validando checksum y estructura.
    pub fn load_snapshot(&self) -> Result<UtxoSet, StorageError> {
        let (set, _) = self.load_snapshot_with_height()?;
        Ok(set)
    }

    /// Carga la instantánea UTXO junto con su `snapshot_height`.
    pub fn load_snapshot_with_height(&self) -> Result<(UtxoSet, u64), StorageError> {
        let path = self.snapshot_path();
        if !path.exists() {
            return Ok((UtxoSet::new(), 0));
        }
        let raw = AtomicFile::read_with_checksum(path)?;
        Self::decode_snapshot_bytes(&raw)
    }

    /// Reaplica los bloques pendientes del WAL incremental (`utxo.wal`) con altura `> min_height`.
    /// Si detecta una cola truncada o corrupta por un corte eléctrico, trunca físicamente `utxo.wal`
    /// al último registro válido y sincroniza a disco para evitar corrupción en escrituras futuras.
    pub fn replay_wal_into(
        &self,
        utxo_set: &mut UtxoSet,
        total_emission_blocks: BlockHeight,
    ) -> Result<u64, StorageError> {
        self.replay_wal_into_since(utxo_set, total_emission_blocks, 0)
    }

    /// Reaplica registros WAL cuya altura sea estrictamente mayor a `snapshot_height`.
    pub fn replay_wal_into_since(
        &self,
        utxo_set: &mut UtxoSet,
        total_emission_blocks: BlockHeight,
        snapshot_height: u64,
    ) -> Result<u64, StorageError> {
        let wal_path = self.wal_path();
        if !wal_path.exists() {
            return Ok(0);
        }
        let raw = std::fs::read(&wal_path)?;
        let mut offset = 0usize;
        let mut replayed = 0u64;
        let mut truncated_tail = false;

        while offset + 4 <= raw.len() {
            let magic = &raw[offset..offset + 4];
            let (header_size, height_u64, recycled, block_len) = if magic == UTXO_WAL_MAGIC_V2 {
                if offset + 32 + 64 > raw.len() {
                    truncated_tail = true;
                    break;
                }
                let h = u64::from_le_bytes(raw[offset + 4..offset + 12].try_into().unwrap());
                let rec = Amount::from_atomic(u128::from_le_bytes(
                    raw[offset + 12..offset + 28].try_into().unwrap(),
                ));
                let blen =
                    u32::from_le_bytes(raw[offset + 28..offset + 32].try_into().unwrap()) as usize;
                (32usize, h, rec, blen)
            } else if magic == UTXO_WAL_MAGIC {
                if offset + 16 + 64 > raw.len() {
                    truncated_tail = true;
                    break;
                }
                let h = u64::from_le_bytes(raw[offset + 4..offset + 12].try_into().unwrap());
                let blen =
                    u32::from_le_bytes(raw[offset + 12..offset + 16].try_into().unwrap()) as usize;
                (16usize, h, Amount::ZERO, blen)
            } else {
                truncated_tail = true;
                break;
            };

            let Some(body_end) = offset
                .checked_add(header_size)
                .and_then(|v| v.checked_add(block_len))
            else {
                truncated_tail = true;
                break;
            };
            let Some(record_end) = body_end.checked_add(64) else {
                truncated_tail = true;
                break;
            };
            if record_end > raw.len() {
                truncated_tail = true;
                break;
            }
            let expected_csum = hash512(&raw[offset..body_end]);
            if expected_csum.as_bytes() != &raw[body_end..record_end] {
                truncated_tail = true;
                break;
            }

            if snapshot_height == 0 || height_u64 > snapshot_height {
                let block = StorageCodec::decode_block(&raw[offset + header_size..body_end])?;
                rots_utxo::BlockApplicator::apply_block_with_recycling(
                    utxo_set,
                    block.coinbase(),
                    block.regular_transactions(),
                    block.header.height,
                    total_emission_blocks,
                    recycled,
                )
                .map_err(|e| {
                    StorageError::SerializationError(format!("Error re-aplicando WAL UTXO: {e}"))
                })?;
                replayed += 1;
            }

            offset = record_end;
        }

        if offset < raw.len() {
            truncated_tail = true;
        }

        // Truncar físicamente la cola corrupta/incompleta para proteger futuros appends
        if truncated_tail {
            if let Ok(file) = std::fs::OpenOptions::new().write(true).open(&wal_path) {
                let _ = file.set_len(offset as u64);
                let _ = file.sync_all();
            }
        }

        Ok(replayed)
    }
}
