//! Almacén y persistencia de instantáneas (snapshots) deterministas del estado UTXO con WAL crash-safe.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use rots_consensus_types::{Block, ShardId};
use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_zk::{PedersenCommitment, PqcNullifier, RangeProof};
use rots_tx::{CompactInputRef, OutPoint, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{AccountId, AccountIndexEntry, AccountIndexRegistry, UtxoEntry, UtxoSet};

use crate::atomic_file::AtomicFile;
use crate::codec::StorageCodec;
use crate::error::StorageError;

/// Número mágico identificador de instantánea de UTXO v5 (incluye `AccountIndexRegistry` y `consumed_receipts`).
pub const UTXO_SNAPSHOT_MAGIC_V5: u32 = 0x55545835; // "UTX5"

/// Número mágico identificador de instantánea de UTXO v4 comprimida con zstd ("UTX4").
pub const UTXO_SNAPSHOT_MAGIC_V4_ZSTD: u32 = 0x55545834; // "UTX4"

/// Límite máximo de bytes descomprimidos para instantáneas UTXO (protección anti zip-bomb: 512 MiB).
pub const MAX_DECOMPRESSED_SNAPSHOT_BYTES: usize = 512 * 1024 * 1024;

/// Ratio máximo de expansión permitido en instantáneas comprimidas zstd `UTX4` (anti-zip-bomb).
#[cfg(all(feature = "zstd-compression", not(target_arch = "wasm32")))]
const MAX_ZSTD_EXPANSION_RATIO: usize = 32;

/// Umbral de tamaño descomprimido (1 MiB) exento del límite de ratio de expansión zstd `UTX4`.
#[cfg(all(feature = "zstd-compression", not(target_arch = "wasm32")))]
const SMALL_SNAPSHOT_EXEMPT_BYTES: usize = 1024 * 1024;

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

/// Gestor de instantáneas deterministas del estado UTXO en disco (prefijado por `shard_id: u16`).
pub struct UtxoStore {
    base_dir: PathBuf,
    shard_id: u16,
}

impl UtxoStore {
    pub fn new<P: AsRef<Path>>(base_dir: P) -> Self {
        Self::new_for_shard(base_dir, 0)
    }

    pub fn new_for_shard<P: AsRef<Path>>(base_dir: P, shard_id: u16) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
            shard_id,
        }
    }

    #[inline]
    pub fn shard_id(&self) -> u16 {
        self.shard_id
    }

    #[inline]
    fn shard_root(&self) -> PathBuf {
        if self.shard_id == 0 {
            self.base_dir.clone()
        } else {
            self.base_dir.join(format!("shard_{:04}", self.shard_id))
        }
    }

    pub(crate) fn snapshot_path(&self) -> PathBuf {
        self.shard_root().join("state").join("utxo_set.snapshot")
    }

    pub(crate) fn wal_path(&self) -> PathBuf {
        self.shard_root().join("state").join("utxo.wal")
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

        // Cabecera v5: Magic (4B) + snapshot_height (8B) + count (4B)
        buf.extend_from_slice(&UTXO_SNAPSHOT_MAGIC_V5.to_le_bytes());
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

        // --- Extensión UTX5: AccountIndexRegistry completo ---
        let acc_idx = utxo_set.account_index();
        buf.push(acc_idx.origin_shard());
        buf.extend_from_slice(&acc_idx.next_account_id().to_le_bytes());
        buf.extend_from_slice(&acc_idx.next_utxo_id().to_le_bytes());

        let accounts = acc_idx.account_entries();
        let acc_count = u32::try_from(accounts.len()).map_err(|_| {
            StorageError::SerializationError("Conteo de cuentas en AccountIndexRegistry excede u32".into())
        })?;
        buf.extend_from_slice(&acc_count.to_le_bytes());
        for entry in accounts {
            buf.extend_from_slice(&entry.account_id.0.to_le_bytes());
            buf.extend_from_slice(entry.address.as_bytes());
            if let Some(ref pk) = entry.xmss_pubkey {
                buf.push(1u8);
                let pk_len = u16::try_from(pk.len()).map_err(|_| {
                    StorageError::SerializationError("xmss_pubkey excede u16 en AccountIndexRegistry".into())
                })?;
                buf.extend_from_slice(&pk_len.to_le_bytes());
                buf.extend_from_slice(pk);
            } else {
                buf.push(0u8);
            }
        }

        let positions = acc_idx.utxo_positions();
        let pos_count = u32::try_from(positions.len()).map_err(|_| {
            StorageError::SerializationError("Conteo de pos_to_outpoint excede u32".into())
        })?;
        buf.extend_from_slice(&pos_count.to_le_bytes());
        for (pos, op) in positions {
            buf.extend_from_slice(&pos.to_bytes_v2());
            buf.extend_from_slice(op.tx_id.as_bytes());
            buf.extend_from_slice(&op.index.to_le_bytes());
        }

        // --- Extensión UTX5: consumed_receipts ordenados lexicográficamente ---
        let mut sorted_consumed: Vec<Hash512> = utxo_set.consumed_receipts().iter().copied().collect();
        sorted_consumed.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let consumed_count = u32::try_from(sorted_consumed.len()).map_err(|_| {
            StorageError::SerializationError("Conteo de consumed_receipts excede u32".into())
        })?;
        buf.extend_from_slice(&consumed_count.to_le_bytes());
        for rid in sorted_consumed {
            buf.extend_from_slice(rid.as_bytes());
        }

        Ok(buf)
    }

    /// Serializa un `UtxoSet` a bytes v3 comprimidos con `zstd` (formato v4 `UTX4`) si la compresión reduce el tamaño.
    pub fn encode_snapshot_bytes_compressed(
        utxo_set: &UtxoSet,
        snapshot_height: u64,
    ) -> Result<Vec<u8>, StorageError> {
        let raw_v3 = Self::encode_snapshot_bytes(utxo_set, snapshot_height)?;
        #[cfg(all(feature = "zstd-compression", not(target_arch = "wasm32")))]
        if raw_v3.len() >= 512 && raw_v3.len() <= MAX_DECOMPRESSED_SNAPSHOT_BYTES {
            if let Ok(uncompressed_len) = u32::try_from(raw_v3.len()) {
                if let Ok(compressed) = zstd::bulk::compress(&raw_v3, 3) {
                    let ratio_ok = raw_v3.len() <= SMALL_SNAPSHOT_EXEMPT_BYTES
                        || raw_v3.len() <= compressed.len().saturating_mul(MAX_ZSTD_EXPANSION_RATIO);
                    if compressed.len() + 8 < raw_v3.len() && ratio_ok {
                        let mut out = Vec::with_capacity(8 + compressed.len());
                        out.extend_from_slice(&UTXO_SNAPSHOT_MAGIC_V4_ZSTD.to_le_bytes());
                        out.extend_from_slice(&uncompressed_len.to_le_bytes());
                        out.extend_from_slice(&compressed);
                        return Ok(out);
                    }
                }
            }
        }
        Ok(raw_v3)
    }

    /// Decodifica y valida íntegramente un payload de snapshot en memoria (sin tocar disco).
    /// Soporta formato v4 comprimido con zstd (`UTX4`), v3 (`UTX3`), v2 (`UTX2`) y legado v1.
    /// Retorna `(UtxoSet, snapshot_height)`.
    pub fn decode_snapshot_bytes(raw: &[u8]) -> Result<(UtxoSet, u64), StorageError> {
        if raw.len() < 4 {
            return Err(StorageError::SerializationError(
                "Instantánea UTXO corrupta o truncada (< 4 bytes)".into(),
            ));
        }

        let mut offset = 0usize;
        let magic_or_count = crate::codec::read_u32_le(raw, &mut offset)?;

        if magic_or_count == UTXO_SNAPSHOT_MAGIC_V4_ZSTD {
            #[cfg(not(all(feature = "zstd-compression", not(target_arch = "wasm32"))))]
            {
                let _ = offset;
                return Err(StorageError::SerializationError(
                    "Instantánea UTXO comprimida con zstd no soportada en esta compilación".into(),
                ));
            }
            #[cfg(all(feature = "zstd-compression", not(target_arch = "wasm32")))]
            {
                let uncompressed_len = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                if uncompressed_len > MAX_DECOMPRESSED_SNAPSHOT_BYTES {
                    return Err(StorageError::SerializationError(format!(
                        "Instantánea UTXO comprimida excede el límite seguro de {} bytes",
                        MAX_DECOMPRESSED_SNAPSHOT_BYTES
                    )));
                }
                // Descompresión en streaming estrictamente acotada de UN ÚNICO frame zstd (M-02):
                // prohíbe frames skippable (`0x184D2A50..5F`), frames concatenados y bytes residuales.
                use std::io::Read;
                let compressed_slice = &raw[offset..];
                // AUD9-A03: Límite estricto de ratio de expansión anti-zip-bomb ANTES de instanciar zstd.
                if uncompressed_len > SMALL_SNAPSHOT_EXEMPT_BYTES
                    && uncompressed_len
                        > compressed_slice.len().saturating_mul(MAX_ZSTD_EXPANSION_RATIO)
                {
                    return Err(StorageError::SerializationError(format!(
                        "Ratio de expansión zstd excede el límite seguro anti-zip-bomb ({} bytes descomprimidos desde {} bytes comprimidos)",
                        uncompressed_len,
                        compressed_slice.len()
                    )));
                }
                if compressed_slice.len() < 4
                    || u32::from_le_bytes(compressed_slice[0..4].try_into().unwrap()) != 0xFD2F_B528
                {
                    return Err(StorageError::SerializationError(
                        "Instantánea UTX4 no comienza con un frame de datos zstd estándar".into(),
                    ));
                }
                let mut cursor = std::io::Cursor::new(compressed_slice);
                let mut decoder = zstd::stream::read::Decoder::with_buffer(&mut cursor)
                    .map_err(|e| {
                        StorageError::SerializationError(format!(
                            "Error inicializando decodificador zstd de snapshot UTXO: {e}"
                        ))
                    })?
                    .single_frame();
                // AUD6-M03: Acotar ventana zstd a 16 MiB (2^24) para evitar amplificación de RAM
                decoder.window_log_max(24).map_err(|e| {
                    StorageError::SerializationError(format!(
                        "Error configurando window_log_max zstd en snapshot UTXO: {e}"
                    ))
                })?;
                let max_allowed = MAX_DECOMPRESSED_SNAPSHOT_BYTES.min(uncompressed_len);
                let mut decompressed = Vec::with_capacity(max_allowed.min(1024 * 1024));
                decoder
                    .by_ref()
                    .take((max_allowed as u64).saturating_add(1))
                    .read_to_end(&mut decompressed)
                    .map_err(|e| {
                        StorageError::SerializationError(format!(
                            "Error descomprimiendo instantánea UTXO zstd: {e}"
                        ))
                    })?;
                drop(decoder);
                if decompressed.len() != uncompressed_len {
                    return Err(StorageError::SerializationError(
                        "Instantánea UTXO comprimida no coincide con la longitud descomprimida declarada".into(),
                    ));
                }
                if (cursor.position() as usize) != compressed_slice.len() {
                    return Err(StorageError::SerializationError(
                        "Instantánea UTXO comprimida UTX4 contiene bytes residuales o frames adicionales tras el frame zstd".into(),
                    ));
                }
                return Self::decode_uncompressed_snapshot_bytes(&decompressed);
            }
        }

        Self::decode_uncompressed_snapshot_bytes(raw)
    }

    fn decode_uncompressed_snapshot_bytes(raw: &[u8]) -> Result<(UtxoSet, u64), StorageError> {
        if raw.len() < 4 {
            return Err(StorageError::SerializationError(
                "Instantánea de UTXO vacía o demasiado corta".into(),
            ));
        }
        let mut offset = 0usize;
        let magic_or_count = crate::codec::read_u32_le(raw, &mut offset)?;
        if magic_or_count == UTXO_SNAPSHOT_MAGIC_V4_ZSTD {
            return Err(StorageError::SerializationError(
                "Compresión UTX4 anidada prohibida (protección anti zip-bomb)".into(),
            ));
        }

        if magic_or_count == UTXO_SNAPSHOT_MAGIC_V5
            || magic_or_count == UTXO_SNAPSHOT_MAGIC_V3
            || magic_or_count == UTXO_SNAPSHOT_MAGIC_V2
        {
            let is_v5 = magic_or_count == UTXO_SNAPSHOT_MAGIC_V5;
            let is_v3_or_newer = is_v5 || magic_or_count == UTXO_SNAPSHOT_MAGIC_V3;
            let snapshot_height = if is_v3_or_newer {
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
                let is_coinbase = match raw[offset] {
                    0 => false,
                    1 => true,
                    other => {
                        return Err(StorageError::SerializationError(format!(
                            "Flag booleano is_coinbase inválido en UTXO: {other}"
                        )));
                    }
                };
                offset += 1;
                let has_comm = match raw[offset] {
                    0 => false,
                    1 => true,
                    other => {
                        return Err(StorageError::SerializationError(format!(
                            "Flag booleano has_comm inválido en UTXO: {other}"
                        )));
                    }
                };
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
                let has_range_proof = match raw[offset] {
                    0 => false,
                    1 => true,
                    other => {
                        return Err(StorageError::SerializationError(format!(
                            "Flag booleano has_range_proof inválido en UTXO: {other}"
                        )));
                    }
                };
                offset += 1;

                let range_proof = if has_range_proof {
                    let rp_len = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                    if rp_len > 512 * 1024 {
                        return Err(StorageError::SerializationError(
                            "RangeProof excede el límite máximo seguro en instantánea UTXO".into(),
                        ));
                    }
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

                let (kem_ciphertext, pqc_commitment, encrypted_payload) = if is_v3_or_newer {
                    if raw.len() < offset + 1 {
                        return Err(StorageError::SerializationError("Falta flag kem".into()));
                    }
                    let has_kem = match raw[offset] {
                        0 => false,
                        1 => true,
                        other => {
                            return Err(StorageError::SerializationError(format!(
                                "Flag booleano has_kem inválido en UTXO: {other}"
                            )));
                        }
                    };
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
                    let has_pqc = match raw[offset] {
                        0 => false,
                        1 => true,
                        other => {
                            return Err(StorageError::SerializationError(format!(
                                "Flag booleano has_pqc inválido en UTXO: {other}"
                            )));
                        }
                    };
                    offset += 1;
                    let pqc = if has_pqc {
                        Some(crate::codec::read_hash512(raw, &mut offset)?)
                    } else {
                        None
                    };

                    if raw.len() < offset + 1 {
                        return Err(StorageError::SerializationError("Falta flag payload".into()));
                    }
                    let has_pay = match raw[offset] {
                        0 => false,
                        1 => true,
                        other => {
                            return Err(StorageError::SerializationError(format!(
                                "Flag booleano has_pay inválido en UTXO: {other}"
                            )));
                        }
                    };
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

            if is_v3_or_newer || offset + 4 <= raw.len() {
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

            if is_v3_or_newer || offset + 4 <= raw.len() {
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

            if is_v3_or_newer || offset + 4 <= raw.len() {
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

            if is_v3_or_newer || offset + 4 <= raw.len() {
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

            if is_v3_or_newer {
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

            if is_v5 {
                if offset >= raw.len() {
                    return Err(StorageError::SerializationError(
                        "Instantánea UTX5 truncada antes de AccountIndexRegistry".into(),
                    ));
                }
                let origin_shard = raw[offset];
                offset += 1;
                let next_account_id = crate::codec::read_u64_le(raw, &mut offset)?;
                let next_utxo_id = crate::codec::read_u64_le(raw, &mut offset)?;

                let acc_count = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                if acc_count > MAX_SNAPSHOT_ENTRIES {
                    return Err(StorageError::SerializationError(
                        "Demasiadas cuentas en AccountIndexRegistry UTX5".into(),
                    ));
                }
                let mut accounts = Vec::with_capacity(acc_count.min(4096));
                let mut seen_acc_ids = std::collections::HashSet::with_capacity(acc_count.min(4096));
                let mut seen_acc_addrs = std::collections::HashSet::with_capacity(acc_count.min(4096));
                for _ in 0..acc_count {
                    let account_id = AccountId(crate::codec::read_u64_le(raw, &mut offset)?);
                    let address = crate::codec::read_hash512(raw, &mut offset)?;
                    if !seen_acc_ids.insert(account_id) || !seen_acc_addrs.insert(address) {
                        return Err(StorageError::SerializationError(
                            "account_id o address duplicado en AccountIndexRegistry UTX5".into(),
                        ));
                    }
                    if offset >= raw.len() {
                        return Err(StorageError::SerializationError(
                            "Falta flag xmss_pubkey en UTX5".into(),
                        ));
                    }
                    let has_pk = match raw[offset] {
                        0 => false,
                        1 => true,
                        other => {
                            return Err(StorageError::SerializationError(format!(
                                "Flag booleano has_pk inválido en UTX5: {other}"
                            )));
                        }
                    };
                    offset += 1;
                    let xmss_pubkey = if has_pk {
                        let pk_len = crate::codec::read_u16_le(raw, &mut offset)? as usize;
                        let pk_end = offset.checked_add(pk_len).ok_or_else(|| {
                            StorageError::SerializationError("Overflow en xmss_pubkey UTX5".into())
                        })?;
                        if pk_len != 49 || raw.len() < pk_end {
                            return Err(StorageError::SerializationError(
                                "xmss_pubkey inválida o truncada en UTX5".into(),
                            ));
                        }
                        let pk = raw[offset..pk_end].to_vec();
                        if hash512(&pk) != address {
                            return Err(StorageError::SerializationError(
                                "xmss_pubkey en UTX5 no corresponde con address".into(),
                            ));
                        }
                        offset = pk_end;
                        Some(pk)
                    } else {
                        None
                    };
                    accounts.push(AccountIndexEntry {
                        account_id,
                        address,
                        xmss_pubkey,
                    });
                }

                let pos_count = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                if pos_count > MAX_SNAPSHOT_ENTRIES {
                    return Err(StorageError::SerializationError(
                        "Demasiadas posiciones UTXO en AccountIndexRegistry UTX5".into(),
                    ));
                }
                let mut positions = Vec::with_capacity(pos_count.min(4096));
                let mut seen_pos = HashSet::with_capacity(pos_count.min(4096));
                let mut seen_ops = HashSet::with_capacity(pos_count.min(4096));
                for _ in 0..pos_count {
                    let pos_end = offset.checked_add(CompactInputRef::SERIALIZED_LEN_V2).ok_or_else(|| {
                        StorageError::SerializationError("Overflow leyendo CompactInputRef en UTX5".into())
                    })?;
                    if raw.len() < pos_end {
                        return Err(StorageError::SerializationError(
                            "CompactInputRef truncado en UTX5".into(),
                        ));
                    }
                    let pos = CompactInputRef::from_bytes_v2(&raw[offset..pos_end])
                        .map_err(|e| StorageError::SerializationError(e.to_string()))?;
                    offset = pos_end;
                    let tx_id = crate::codec::read_hash512(raw, &mut offset)?;
                    let index = crate::codec::read_u32_le(raw, &mut offset)?;
                    let op = OutPoint::new(tx_id, index);
                    if !seen_pos.insert(pos) || !seen_ops.insert(op) {
                        return Err(StorageError::SerializationError(
                            "Posición CompactInputRef u OutPoint duplicado en AccountIndexRegistry UTX5"
                                .into(),
                        ));
                    }
                    positions.push((pos, op));
                }

                *utxo_set.account_index_mut() = AccountIndexRegistry::restore_from_snapshot(
                    origin_shard,
                    next_account_id,
                    next_utxo_id,
                    accounts,
                    positions,
                );

                let consumed_count = crate::codec::read_u32_le(raw, &mut offset)? as usize;
                if consumed_count > MAX_SNAPSHOT_ENTRIES {
                    return Err(StorageError::SerializationError(
                        "Demasiados consumed_receipts en UTX5".into(),
                    ));
                }
                for _ in 0..consumed_count {
                    let rid = crate::codec::read_hash512(raw, &mut offset)?;
                    let _ = utxo_set.mark_receipt_consumed(rid);
                }
            }

            if offset != raw.len() {
                return Err(StorageError::SerializationError(
                    "Bytes residuales en instantánea UTXO v2/v3/v5".into(),
                ));
            }

            Ok((utxo_set, snapshot_height))
        } else {
            // Formato v1 legado
            let count = magic_or_count as usize;
            if count > MAX_SNAPSHOT_ENTRIES {
                return Err(StorageError::SerializationError(
                    "Demasiadas entradas en instantánea UTXO v1".into(),
                ));
            }
            let expected_min_len = count
                .checked_mul(UTXO_ENTRY_SERIALIZED_SIZE)
                .and_then(|n| n.checked_add(4))
                .ok_or_else(|| {
                    StorageError::SerializationError(
                        "Desbordamiento de tamaño en instantánea UTXO v1".into(),
                    )
                })?;
            if raw.len() != expected_min_len {
                return Err(StorageError::SerializationError(format!(
                    "Instantánea de UTXO legada de longitud inválida: esperados {}, encontrados {}",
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
                let is_coinbase = match raw[offset] {
                    0 => false,
                    1 => true,
                    other => {
                        return Err(StorageError::SerializationError(format!(
                            "Flag booleano is_coinbase inválido en UTXO v1: {other}"
                        )));
                    }
                };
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

    /// Guarda una instantánea completa determinista del conjunto UTXO con altura `0`.
    /// No mezclar con `utxo.wal` activo en producción; usar `save_snapshot_at_height` (AUD7-B07).
    #[deprecated(note = "Usar `save_snapshot_at_height(utxo_set, height)` para durabilidad crash-safe con WAL (AUD7-B07)")]
    pub fn save_snapshot(&self, utxo_set: &UtxoSet) -> Result<(), StorageError> {
        self.save_snapshot_at_height(utxo_set, 0)
    }

    /// Guarda una instantánea completa determinista registrando `snapshot_height` para crash-safe WAL replay
    /// (comprimida con `zstd` en formato `UTX4` cuando reduce el tamaño en disco).
    pub fn save_snapshot_at_height(
        &self,
        utxo_set: &UtxoSet,
        snapshot_height: u64,
    ) -> Result<(), StorageError> {
        let buf = Self::encode_snapshot_bytes_compressed(utxo_set, snapshot_height)?;
        let path = self.snapshot_path();
        AtomicFile::write_with_checksum(path, &buf)?;
        let wal = self.wal_path();
        if wal.exists() {
            std::fs::remove_file(&wal)?;
            #[cfg(unix)]
            if let Some(parent) = wal.parent() {
                let dir = std::fs::File::open(parent)?;
                dir.sync_all()?;
            }
        }
        Ok(())
    }

    /// Guarda una instantánea podada (sin `RangeProof`s históricos) y comprimida con `zstd` a una altura específica.
    pub fn save_snapshot_pruned_at_height(
        &self,
        utxo_set: &UtxoSet,
        snapshot_height: u64,
    ) -> Result<(), StorageError> {
        let mut pruned_set = utxo_set.clone();
        pruned_set.prune_range_proofs();
        self.save_snapshot_at_height(&pruned_set, snapshot_height)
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
        #[cfg(unix)]
        if let Some(parent) = wal_path.parent() {
            let dir = std::fs::File::open(parent)?;
            dir.sync_all()?;
        }
        Ok(())
    }

    /// Guarda una instantánea podada (pruned) del conjunto UTXO, omitiendo los bytes de RangeProof.
    #[deprecated(note = "AUD9-M14: Usar `save_snapshot_pruned_at_height(utxo_set, height)` para recuperación crash-safe con utxo.wal.")]
    pub fn save_snapshot_pruned(&self, utxo_set: &UtxoSet) -> Result<(), StorageError> {
        let mut pruned_set = utxo_set.clone();
        pruned_set.prune_range_proofs();
        self.save_snapshot_at_height(&pruned_set, 0)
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

    /// Reaplica registros WAL cuya altura sea estrictamente mayor a `snapshot_height` (modo Monolithic `active_shards = 1`).
    pub fn replay_wal_into_since(
        &self,
        utxo_set: &mut UtxoSet,
        total_emission_blocks: BlockHeight,
        snapshot_height: u64,
    ) -> Result<u64, StorageError> {
        self.replay_wal_into_since_bounded(
            utxo_set,
            total_emission_blocks,
            snapshot_height,
            None,
        )
        .map(|n| n as u64)
    }

    /// Reaplica registros WAL en modo Monolithic (`active_shards = 1`) acotados a
    /// `(min_height_exclusive, max_height_inclusive]` (AUD16-A04).
    pub fn replay_wal_into_since_bounded(
        &self,
        utxo_set: &mut UtxoSet,
        total_emission_blocks: BlockHeight,
        min_height_exclusive: u64,
        max_height_inclusive: Option<u64>,
    ) -> Result<usize, StorageError> {
        let mut empty_roots = HashMap::new();
        self.replay_wal_into_since_for_shard_bounded(
            utxo_set,
            total_emission_blocks,
            min_height_exclusive,
            max_height_inclusive,
            1,
            &mut empty_roots,
        )
    }

    /// Reaplica registros WAL en modo multi-shard (`active_shards`, `self.shard_id`) verificando
    /// `incoming_receipts` contra `anchored_roots`, actualizando `anchored_roots` con los `shard_anchors`
    /// de bloques del Shard 0 y validando `height_u64 == block.header.height` (AUD4-A02).
    pub fn replay_wal_into_since_for_shard(
        &self,
        utxo_set: &mut UtxoSet,
        total_emission_blocks: BlockHeight,
        snapshot_height: u64,
        active_shards: u16,
        anchored_roots: &mut HashMap<(ShardId, BlockHeight), Hash512>,
    ) -> Result<u64, StorageError> {
        self.replay_wal_into_since_for_shard_bounded(
            utxo_set,
            total_emission_blocks,
            snapshot_height,
            None,
            active_shards,
            anchored_roots,
        )
        .map(|n| n as u64)
    }

    /// Reaplica registros WAL en modo multi-shard acotados a `(min_height_exclusive, max_height_inclusive]`
    /// omitiendo cualquier registro cuya altura de bloque exceda `max_height_inclusive` (AUD16-A04).
    pub fn replay_wal_into_since_for_shard_bounded(
        &self,
        utxo_set: &mut UtxoSet,
        total_emission_blocks: BlockHeight,
        min_height_exclusive: u64,
        max_height_inclusive: Option<u64>,
        active_shards: u16,
        anchored_roots: &mut HashMap<(ShardId, BlockHeight), Hash512>,
    ) -> Result<usize, StorageError> {
        let wal_path = self.wal_path();
        if !wal_path.exists() {
            return Ok(0);
        }
        let raw = std::fs::read(&wal_path)?;
        let mut offset = 0usize;
        let mut replayed = 0usize;
        let mut truncated_tail = false;
        let mut last_replayed: Option<(u64, Hash512)> = None;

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

            if height_u64 > min_height_exclusive || (min_height_exclusive == 0 && height_u64 == 0) {
                let block = StorageCodec::decode_block(&raw[offset + header_size..body_end])?;
                if block.header.height.as_u64() != height_u64 {
                    return Err(StorageError::SerializationError(format!(
                        "Inconsistencia de altura en WAL: cabecera={} vs bloque={}",
                        height_u64,
                        block.header.height.as_u64()
                    )));
                }
                if max_height_inclusive.is_some_and(|max_h| block.header.height.as_u64() > max_h) {
                    truncated_tail = true;
                    break;
                }
                let block_hash = block.header.block_hash_for_shard(ShardId::new(self.shard_id));
                if let Some((last_h, last_hash)) = last_replayed {
                    if height_u64 == last_h {
                        if block_hash == last_hash {
                            offset = record_end;
                            continue;
                        }
                        return Err(StorageError::SerializationError(format!(
                            "WAL inconsistente: altura duplicada {height_u64} con hash distinto ({last_hash} vs {block_hash})"
                        )));
                    }
                }
                let (_fees, mut outgoing_receipts) = rots_utxo::BlockApplicator::apply_block_for_shard(
                    utxo_set,
                    block.coinbase(),
                    block.regular_transactions(),
                    &block.incoming_receipts,
                    block.header.height,
                    total_emission_blocks,
                    recycled,
                    block.batch_sig_proof.as_ref(),
                    ShardId::new(self.shard_id),
                    active_shards,
                    anchored_roots,
                )
                .map_err(|e| {
                    StorageError::SerializationError(format!("Error re-aplicando WAL UTXO: {e}"))
                })?;
                // AUD17-C02 / AUD17-B01: En shards secundarios, recolectar también los recibos
                // `is_unbond_request` emitidos por TXs regulares con salida transparente a
                // `staking_unbond_address()` en el mismo orden exacto (`[TXs regulares -> unbond_request -> Coinbase]`)
                // antes de verificar `outgoing_receipts_root`.
                if active_shards > 1 && !ShardId::new(self.shard_id).is_beacon() {
                    let unbond_addr = rots_staking::staking_unbond_address();
                    let shard_id = ShardId::new(self.shard_id);
                    let mut unbond_reqs = Vec::new();
                    for tx in block.regular_transactions() {
                        let touches_unbond = tx.outputs.iter().any(|out| {
                            out.recipient_pubkey_hash == unbond_addr && !out.is_confidential()
                        });
                        if !touches_unbond {
                            continue;
                        }
                        if let Some(first_in) = tx.inputs.first().filter(|i| !i.public_key.is_empty())
                        {
                            let sender_id = hash512(&first_in.public_key);
                            unbond_reqs.push(
                                rots_consensus_types::CrossShardReceipt::new_unbond_request(
                                    shard_id,
                                    block.header.height,
                                    tx.tx_id(),
                                    sender_id,
                                ),
                            );
                        }
                    }
                    if !unbond_reqs.is_empty() {
                        let insert_pos = outgoing_receipts
                            .iter()
                            .position(|r| r.is_coinbase)
                            .unwrap_or(outgoing_receipts.len());
                        outgoing_receipts.splice(insert_pos..insert_pos, unbond_reqs);
                    }
                }
                // AUD17-B01: Verificar coincidencia exacta de outgoing_receipts_root tras reaplicar bloque desde WAL.
                let computed_receipts_root =
                    rots_consensus_types::CrossShardReceipt::compute_receipts_root(&outgoing_receipts);
                if computed_receipts_root != block.header.outgoing_receipts_root {
                    return Err(StorageError::SerializationError(format!(
                        "Inconsistencia de outgoing_receipts_root en replay WAL (altura={height_u64}): esperado {}, calculado {}",
                        block.header.outgoing_receipts_root, computed_receipts_root
                    )));
                }
                // R2-M09: Registrar `shard_anchors` DESPUÉS de aplicar el bloque exitosamente
                // (paridad exacta con `ConsensusWorker::commit_single_block_to_state_and_disk`).
                if self.shard_id == 0 {
                    if !block.header.outgoing_receipts_root.is_zero() {
                        anchored_roots.insert(
                            (ShardId::BEACON, block.header.height),
                            block.header.outgoing_receipts_root,
                        );
                    }
                    for anchor in &block.shard_anchors {
                        if !anchor.outgoing_receipts_root.is_zero() {
                            anchored_roots.insert(
                                (anchor.shard_id, anchor.height),
                                anchor.outgoing_receipts_root,
                            );
                        }
                    }
                }
                last_replayed = Some((height_u64, block_hash));
                replayed += 1;
            }

            offset = record_end;
        }

        if offset < raw.len() {
            truncated_tail = true;
        }

        // Truncar físicamente la cola corrupta/incompleta para proteger futuros appends (AUD6-B05)
        if truncated_tail {
            let file = std::fs::OpenOptions::new().write(true).open(&wal_path)?;
            file.set_len(offset as u64)?;
            file.sync_all()?;
        }

        Ok(replayed)
    }
}

#[cfg(test)]
mod snapshot_v5_tests {
    use super::*;
    use rots_consensus_types::CrossShardReceipt;

    #[test]
    fn test_utxo_snapshot_v5_roundtrip_account_index_and_consumed_receipts() {
        let dir = std::env::temp_dir().join(format!(
            "rots_utx5_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = UtxoStore::new_for_shard(&dir, 1);

        let mut set = UtxoSet::new();
        set.account_index_mut().set_origin_shard(1);

        let mut addr_s1 = [0u8; 64];
        addr_s1[0] = 1; // shard 1 para active_shards = 2
        let addr_s1 = Hash512::from_bytes(addr_s1);
        let op = OutPoint::new(Hash512::from_bytes([0xAB; 64]), 0);
        set.insert(
            op,
            UtxoEntry::new_regular(TxOutput::new(Amount::from_atomic(50_000), addr_s1), BlockHeight::new(3)),
        );
        set.account_index_mut().register_address(addr_s1);
        set.account_index_mut()
            .register_utxo(CompactInputRef::new_in_shard(1, 3, 1, 0), op);

        let receipt = CrossShardReceipt {
            source_shard: ShardId(0),
            dest_shard: ShardId(1),
            source_height: BlockHeight::new(2),
            source_tx_id: Hash512::from_bytes([0xCD; 64]),
            output_index: 0,
            recipient: addr_s1,
            amount: Amount::from_atomic(10_000),
            is_coinbase: false,
            is_unbond_request: false,
        };
        set.apply_incoming_receipt(&receipt, ShardId(1), 2, BlockHeight::new(3))
            .expect("acreditar recibo");

        let root_before = set.state_root();
        store.save_snapshot_at_height(&set, 3).expect("guardar snapshot UTX5");

        let (mut reloaded, h) = store.load_snapshot_with_height().expect("cargar snapshot UTX5");
        assert_eq!(h, 3);
        assert_eq!(reloaded.state_root(), root_before);
        assert_eq!(reloaded.account_index().origin_shard(), 1);
        assert!(reloaded.is_receipt_consumed(&receipt.receipt_id()));

        // Replay del mismo recibo tras recarga debe ser rechazado
        assert!(reloaded
            .apply_incoming_receipt(&receipt, ShardId(1), 2, BlockHeight::new(4))
            .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_aud10_a03_highly_compressible_snapshot_falls_back_to_v3_and_reloads() {
        let mut set = UtxoSet::new();
        // > SMALL_SNAPSHOT_EXEMPT_BYTES (1 MiB) de datos altamente compresibles (ratio zstd >> 32x)
        for _ in 0..20_000 {
            set.append_leaf_owner(Hash512::ZERO);
        }

        let encoded = UtxoStore::encode_snapshot_bytes_compressed(&set, 42)
            .expect("encode_snapshot_bytes_compressed no debe fallar en snapshots altamente compresibles");
        assert!(encoded.len() > SMALL_SNAPSHOT_EXEMPT_BYTES);
        let magic = u32::from_le_bytes(encoded[0..4].try_into().unwrap());
        assert_ne!(
            magic, UTXO_SNAPSHOT_MAGIC_V4_ZSTD,
            "AUD10-A03: snapshot con ratio zstd > 32x debe hacer fallback sin comprimir"
        );
        assert_eq!(magic, UTXO_SNAPSHOT_MAGIC_V5);

        let (decoded, h) = UtxoStore::decode_snapshot_bytes(&encoded)
            .expect("snapshot fallback sin comprimir debe decodificarse limpiamente");
        assert_eq!(h, 42);
        assert_eq!(decoded.leaf_owners().len(), 20_000);
    }

    #[test]
    fn test_aud10_m06_wal_replay_records_beacon_outgoing_receipts_root() {
        use rots_consensus_types::{BlockHeader, QuorumCertificate, ViewNumber};
        use rots_crypto_hash::MerkleTree512;
        use rots_tx::CoinbaseBuilder;

        let dir = std::env::temp_dir().join(format!(
            "rots_aud10_m06_wal_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = UtxoStore::new_for_shard(&dir, 0);

        let height = BlockHeight::new(1);
        let total_blocks = BlockHeight::new(1_000_000);
        // AUD17-B01: usar una salida coinbase real dirigida a Shard 1 para que
        // `outgoing_receipts_root` coincida exactamente con el recibo emitido durante el replay WAL.
        let mut recipient_s1 = [0u8; 64];
        recipient_s1[0] = 1; // shard 1 para active_shards = 2
        let recipient_s1 = Hash512::from_bytes(recipient_s1);
        let coinbase = CoinbaseBuilder::build(
            height,
            Amount::from_atomic(1_000),
            recipient_s1,
            b"m06",
        )
        .unwrap();
        let expected_receipt = CrossShardReceipt {
            source_shard: ShardId::BEACON,
            dest_shard: ShardId::new(1),
            source_height: height,
            source_tx_id: coinbase.tx_id(),
            output_index: 0,
            recipient: recipient_s1,
            amount: Amount::from_atomic(1_000),
            is_coinbase: true,
            is_unbond_request: false,
        };
        let out_root = CrossShardReceipt::compute_receipts_root(&[expected_receipt]);
        let tx_root = MerkleTree512::from_leaves(&[coinbase.tx_id()])
            .unwrap()
            .root();

        let header = BlockHeader {
            parent_hash: Hash512::ZERO,
            height,
            view: ViewNumber::new(1),
            tx_merkle_root: tx_root,
            state_root: Hash512::ZERO,
            timestamp: 1_700_000_001,
            proposer: Hash512::from_bytes([0x22; 64]),
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: out_root,
        };
        let block = Block::new(header, vec![coinbase]).unwrap();
        store.append_block_wal(&block).unwrap();

        let mut utxo_set = UtxoSet::new();
        let mut anchored_roots = HashMap::new();
        let replayed = store
            .replay_wal_into_since_for_shard(
                &mut utxo_set,
                total_blocks,
                0,
                2,
                &mut anchored_roots,
            )
            .expect("replay WAL beacon debe tener éxito");
        assert_eq!(replayed, 1);
        assert_eq!(
            anchored_roots.get(&(ShardId::BEACON, height)),
            Some(&out_root),
            "AUD10-M06: WAL replay del Beacon debe registrar header.outgoing_receipts_root"
        );

        // AUD17-B01: un outgoing_receipts_root falsificado en WAL debe ser rechazado.
        let bad_dir = std::env::temp_dir().join(format!(
            "rots_aud17_b01_wal_bad_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let bad_store = UtxoStore::new_for_shard(&bad_dir, 0);
        let mut bad_block = block.clone();
        bad_block.header.outgoing_receipts_root = Hash512::from_bytes([0xEE; 64]);
        bad_store.append_block_wal(&bad_block).unwrap();
        let mut bad_utxo = UtxoSet::new();
        let mut bad_roots = HashMap::new();
        assert!(bad_store
            .replay_wal_into_since_for_shard(&mut bad_utxo, total_blocks, 0, 2, &mut bad_roots)
            .is_err());

        let _ = std::fs::remove_dir_all(&bad_dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_aud17_closure_secondary_shard_wal_replay_with_unbond_request() {
        use rots_consensus_types::{BlockHeader, QuorumCertificate, ViewNumber};
        use rots_crypto_hash::MerkleTree512;
        use rots_tx::CoinbaseBuilder;

        let dir = std::env::temp_dir().join(format!(
            "rots_aud17_unbond_wal_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let shard_id = ShardId::new(1);
        let active_shards = 2u16;
        let total_blocks = BlockHeight::new(100_000);
        let store = UtxoStore::new_for_shard(&dir, shard_id.as_u16());

        // Generar clave ML-DSA-87 cuya cuenta pertenezca a shard 1 y un UTXO inicial.
        let (kp, pk_bytes, owner_hash) = loop {
            let candidate_kp = rots_crypto_pqc::MlDsa87KeyPair::generate().expect("keygen");
            let candidate_pk = candidate_kp.public_key().as_bytes().to_vec();
            let candidate_hash = hash512(&candidate_pk);
            if (candidate_hash.as_bytes()[0] as u16) % active_shards == shard_id.as_u16() {
                break (candidate_kp, candidate_pk, candidate_hash);
            }
        };
        let prev_out = rots_tx::OutPoint::new(Hash512::from_bytes([0x44; 64]), 0);
        let mut utxo_set = UtxoSet::new();
        utxo_set.insert(
            prev_out,
            rots_utxo::UtxoEntry::new_regular(
                rots_tx::TxOutput::new(Amount::from_atomic(10_000), owner_hash),
                BlockHeight::new(1),
            ),
        );

        // Construir TX regular en shard 1 con salida transparente a staking_unbond_address().
        let unbond_addr = rots_staking::staking_unbond_address();
        let mut tx = rots_tx::Transaction::new(
            1,
            vec![rots_tx::TxInput::new(prev_out, Vec::new(), pk_bytes.clone())],
            vec![rots_tx::TxOutput::new(Amount::from_atomic(5_000), unbond_addr)],
            BlockHeight::new(0),
        )
        .expect("build tx");
        let sighash = tx
            .sighash_for_shard(0, shard_id.as_u16())
            .expect("sighash");
        tx.inputs[0].signature = kp
            .sign(sighash.as_bytes())
            .expect("sign tx")
            .as_bytes()
            .to_vec();

        let height = BlockHeight::new(2);
        let coinbase = CoinbaseBuilder::build(
            height,
            Amount::from_atomic(5_000),
            owner_hash,
            b"unbond_wal",
        )
        .unwrap();

        // Calcular outgoing_receipts_root exacto incluyendo el recibo `is_unbond_request`.
        let mut sim_utxo = utxo_set.clone();
        let mut sim_anchors = HashMap::new();
        let (_fees, mut expected_receipts) = rots_utxo::BlockApplicator::apply_block_for_shard(
            &mut sim_utxo,
            &coinbase,
            std::slice::from_ref(&tx),
            &[],
            height,
            total_blocks,
            Amount::ZERO,
            None,
            shard_id,
            active_shards,
            &mut sim_anchors,
        )
        .expect("apply_block_for_shard simulado");
        let unbond_receipt = rots_consensus_types::CrossShardReceipt::new_unbond_request(
            shard_id,
            height,
            tx.tx_id(),
            owner_hash,
        );
        let insert_pos = expected_receipts
            .iter()
            .position(|r| r.is_coinbase)
            .unwrap_or(expected_receipts.len());
        expected_receipts.insert(insert_pos, unbond_receipt);
        let expected_out_root =
            rots_consensus_types::CrossShardReceipt::compute_receipts_root(&expected_receipts);

        let txs = vec![coinbase, tx];
        let tx_ids: Vec<Hash512> = txs.iter().map(|t| t.tx_id()).collect();
        let tx_root = MerkleTree512::from_leaves(&tx_ids).unwrap().root();
        let header = BlockHeader {
            parent_hash: Hash512::ZERO,
            height,
            view: ViewNumber::new(2),
            tx_merkle_root: tx_root,
            state_root: Hash512::ZERO,
            timestamp: 1_700_000_002,
            proposer: owner_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: expected_out_root,
        };
        let block = Block::new(header, txs).unwrap();
        store.append_block_wal(&block).unwrap();

        let mut anchored_roots = HashMap::new();
        let replayed = store
            .replay_wal_into_since_for_shard(
                &mut utxo_set,
                total_blocks,
                1,
                active_shards,
                &mut anchored_roots,
            )
            .expect("replay WAL en shard secundario con unbond_request debe coincidir");
        assert_eq!(replayed, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
