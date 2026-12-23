//! Fachada unificada de base de datos en disco (Database).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ShardId, ValidatorInfo, ValidatorSet, ViewNumber};
use rots_crypto_hash::Hash512;
use rots_staking::StakingPool;
use rots_types::BlockHeight;
use rots_utxo::UtxoSet;

use crate::account_store::{AccountEntry, AccountStore};
use crate::atomic_file::AtomicFile;
use crate::block_store::BlockStore;
use crate::error::StorageError;
use crate::meta_store::{ChainMetadata, MetaStore};
use crate::pruner::{PruneReport, PruningPolicy};
use crate::qc_store::QcStore;
use crate::safety_store::{SafetyState, SafetyStore};
use crate::staking_store::StakingStore;
use crate::utxo_store::UtxoStore;

/// Número mágico del manifiesto atómico de checkpoint legacy (`CMN1`).
const COMMIT_MANIFEST_V1_MAGIC: &[u8; 4] = b"CMN1";
/// Número mágico del manifiesto atómico de checkpoint actual (`CMN2`, AUD18-A03).
pub const COMMIT_MANIFEST_MAGIC: &[u8; 4] = b"CMN2";

/// Manifiesto atómico que compromete un checkpoint multi-artefacto a una altura y generación exactas (AUD17-A01/A02, AUD18-A03).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitManifest {
    pub height: BlockHeight,
    pub utxo_height: u64,
    pub generation: u32,
    pub has_staking: bool,
    pub has_accounts: bool,
    pub has_anchored_roots: bool,
    pub has_epoch_entropy: bool,
    pub has_metadata: bool,
    pub has_shard_control: bool,
    pub has_shard_committees: bool,
}

impl CommitManifest {
    pub const V1_SERIALIZED_LEN: usize = 4 + 8 + 8 + 1;
    pub const SERIALIZED_LEN: usize = 4 + 8 + 8 + 4 + 1;

    pub fn to_bytes(&self) -> [u8; Self::SERIALIZED_LEN] {
        let mut buf = [0u8; Self::SERIALIZED_LEN];
        buf[0..4].copy_from_slice(COMMIT_MANIFEST_MAGIC);
        buf[4..12].copy_from_slice(&self.height.as_u64().to_le_bytes());
        buf[12..20].copy_from_slice(&self.utxo_height.to_le_bytes());
        buf[20..24].copy_from_slice(&self.generation.to_le_bytes());
        let mut flags = 0u8;
        if self.has_staking {
            flags |= 1 << 0;
        }
        if self.has_accounts {
            flags |= 1 << 1;
        }
        if self.has_anchored_roots {
            flags |= 1 << 2;
        }
        if self.has_epoch_entropy {
            flags |= 1 << 3;
        }
        if self.has_metadata {
            flags |= 1 << 4;
        }
        if self.has_shard_control {
            flags |= 1 << 5;
        }
        if self.has_shard_committees {
            flags |= 1 << 6;
        }
        buf[24] = flags;
        buf
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, StorageError> {
        if raw.len() == Self::V1_SERIALIZED_LEN && &raw[0..4] == COMMIT_MANIFEST_V1_MAGIC {
            let height = BlockHeight::new(u64::from_le_bytes(raw[4..12].try_into().unwrap()));
            let utxo_height = u64::from_le_bytes(raw[12..20].try_into().unwrap());
            let flags = raw[20];
            if flags & !0b0001_1111 != 0 {
                return Err(StorageError::SerializationError(
                    "Flags desconocidos en commit_manifest.bin (CMN1)".into(),
                ));
            }
            return Ok(Self {
                height,
                utxo_height,
                generation: 0,
                has_staking: (flags & (1 << 0)) != 0,
                has_accounts: (flags & (1 << 1)) != 0,
                has_anchored_roots: (flags & (1 << 2)) != 0,
                has_epoch_entropy: (flags & (1 << 3)) != 0,
                has_metadata: (flags & (1 << 4)) != 0,
                has_shard_control: false,
                has_shard_committees: false,
            });
        }
        if raw.len() != Self::SERIALIZED_LEN || &raw[0..4] != COMMIT_MANIFEST_MAGIC {
            return Err(StorageError::SerializationError(
                "Cabecera o longitud inválida en commit_manifest.bin (esperado CMN1/CMN2)".into(),
            ));
        }
        let height = BlockHeight::new(u64::from_le_bytes(raw[4..12].try_into().unwrap()));
        let utxo_height = u64::from_le_bytes(raw[12..20].try_into().unwrap());
        let generation = u32::from_le_bytes(raw[20..24].try_into().unwrap());
        let flags = raw[24];
        if flags & !0b0111_1111 != 0 {
            return Err(StorageError::SerializationError(
                "Flags desconocidos en commit_manifest.bin (CMN2)".into(),
            ));
        }
        Ok(Self {
            height,
            utxo_height,
            generation,
            has_staking: (flags & (1 << 0)) != 0,
            has_accounts: (flags & (1 << 1)) != 0,
            has_anchored_roots: (flags & (1 << 2)) != 0,
            has_epoch_entropy: (flags & (1 << 3)) != 0,
            has_metadata: (flags & (1 << 4)) != 0,
            has_shard_control: (flags & (1 << 5)) != 0,
            has_shard_committees: (flags & (1 << 6)) != 0,
        })
    }
}

/// Base de datos de persistencia atómica en disco para el nodo ROTS con bloqueo exclusivo por directorio/shard.
pub struct Database {
    base_dir: PathBuf,
    shard_id: u16,
    _lock_file: std::fs::File,
    block_store: BlockStore,
    qc_store: QcStore,
    utxo_store: UtxoStore,
    account_store: AccountStore,
    meta_store: MetaStore,
    safety_store: SafetyStore,
    staking_store: StakingStore,
}

impl Database {
    /// Abre o crea una base de datos para Shard 0 (prefijo por defecto, 100% retrocompatible).
    pub fn open<P: AsRef<Path>>(data_dir: P) -> Result<Self, StorageError> {
        Self::open_for_shard(data_dir, 0)
    }

    /// Abre o crea una base de datos prefijada por `shard_id: u16` (`0` = Beacon/Monolithic).
    pub fn open_for_shard<P: AsRef<Path>>(data_dir: P, shard_id: u16) -> Result<Self, StorageError> {
        let base_dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&base_dir)?;

        let lock_name = if shard_id == 0 {
            ".rots.lock".to_string()
        } else {
            format!(".rots.shard_{:04}.lock", shard_id)
        };
        let lock_path = base_dir.join(lock_name);
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        lock_file.try_lock().map_err(|e| {
            StorageError::SerializationError(format!(
                "Base de datos ya bloqueada exclusivamente por otro proceso: {e}"
            ))
        })?;

        let shard_root = if shard_id == 0 {
            base_dir.clone()
        } else {
            base_dir.join(format!("shard_{:04}", shard_id))
        };

        let block_store = BlockStore::new_for_shard(&base_dir, shard_id);
        let qc_store = QcStore::new_for_shard(&base_dir, shard_id);
        let utxo_store = UtxoStore::new_for_shard(&base_dir, shard_id);
        let account_store = AccountStore::new(&shard_root);
        let meta_store = MetaStore::new(&shard_root);
        let safety_store = SafetyStore::new(&shard_root);
        let staking_store = StakingStore::new(&shard_root);

        Ok(Self {
            base_dir,
            shard_id,
            _lock_file: lock_file,
            block_store,
            qc_store,
            utxo_store,
            account_store,
            meta_store,
            safety_store,
            staking_store,
        })
    }

    /// Directorio raíz en disco asignado a este shard (`base_dir` para Shard 0, `base_dir/shard_XXXX` para `s >= 1`).
    pub fn shard_root_dir(&self) -> PathBuf {
        if self.shard_id == 0 {
            self.base_dir.clone()
        } else {
            self.base_dir.join(format!("shard_{:04}", self.shard_id))
        }
    }

    /// Retorna el identificador de shard de esta instancia de base de datos (`0` = Beacon/Monolithic).
    #[inline]
    pub fn shard_id(&self) -> u16 {
        self.shard_id
    }

    /// Retorna la ruta al directorio raíz de la base de datos.
    #[inline]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    fn shard_control_path(&self) -> PathBuf {
        self.base_dir.join("shard_control_state.bin")
    }

    fn shard_committees_path(&self) -> PathBuf {
        self.base_dir.join("shard_committees.bin")
    }

    /// Persiste atómicamente `ShardControlState` con suma de verificación en disco (CRIT-02, AUD18-A03).
    pub fn save_shard_control_state(
        &self,
        state: &rots_consensus_types::ShardControlState,
    ) -> Result<(), StorageError> {
        let bytes = state.to_bytes();
        AtomicFile::write_with_checksum(self.shard_control_path(), &bytes)?;
        if let Some(mut manifest) = self.load_commit_manifest()? {
            let ckpt_path = self
                .checkpoint_dir_for(manifest.height.as_u64(), manifest.generation)
                .join("shard_control.bin");
            AtomicFile::write_with_checksum(ckpt_path, &bytes)?;
            if !manifest.has_shard_control {
                manifest.has_shard_control = true;
                AtomicFile::write_with_checksum(
                    self.commit_manifest_path(),
                    &manifest.to_bytes(),
                )?;
            }
        }
        Ok(())
    }

    /// Carga y verifica `ShardControlState` desde el checkpoint activo (`commit_manifest.bin`)
    /// o desde la ruta legacy si no está comprometido en el manifiesto (CRIT-02, AUD18-A03).
    pub fn load_shard_control_state(
        &self,
    ) -> Result<Option<rots_consensus_types::ShardControlState>, StorageError> {
        if let Some(manifest) = self.load_commit_manifest()? {
            if manifest.has_shard_control {
                let path = self
                    .checkpoint_dir_for(manifest.height.as_u64(), manifest.generation)
                    .join("shard_control.bin");
                let raw = AtomicFile::read_with_checksum(path)?;
                let state =
                    rots_consensus_types::ShardControlState::from_bytes(&raw).map_err(|e| {
                        StorageError::SerializationError(format!(
                            "Error deserializando ShardControlState: {e}"
                        ))
                    })?;
                return Ok(Some(state));
            }
        }
        let path = self.shard_control_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = AtomicFile::read_with_checksum(&path)?;
        let state = rots_consensus_types::ShardControlState::from_bytes(&raw).map_err(|e| {
            StorageError::SerializationError(format!(
                "Error deserializando ShardControlState: {e}"
            ))
        })?;
        Ok(Some(state))
    }

    fn encode_shard_committees(
        committees: &BTreeMap<ShardId, ValidatorSet>,
    ) -> Result<Vec<u8>, StorageError> {
        const MAGIC: &[u8; 5] = b"SHCM1";
        let mut buf = Vec::with_capacity(64 + committees.len() * 256);
        buf.extend_from_slice(MAGIC);
        let shard_count = u16::try_from(committees.len()).map_err(|_| {
            StorageError::SerializationError("Demasiados shards al persistir subcomités".into())
        })?;
        buf.extend_from_slice(&shard_count.to_le_bytes());
        for (sid, vs) in committees {
            buf.extend_from_slice(&sid.as_u16().to_le_bytes());
            let vals = vs.validators();
            let val_count = u32::try_from(vals.len()).map_err(|_| {
                StorageError::SerializationError(
                    "Demasiados validadores al persistir subcomité".into(),
                )
            })?;
            buf.extend_from_slice(&val_count.to_le_bytes());
            for v in vals {
                buf.extend_from_slice(v.validator_id.as_bytes());
                buf.extend_from_slice(&v.weight.to_le_bytes());
                let pk_len = u32::try_from(v.public_key.len()).map_err(|_| {
                    StorageError::SerializationError(
                        "Clave pública demasiado grande en subcomité".into(),
                    )
                })?;
                buf.extend_from_slice(&pk_len.to_le_bytes());
                buf.extend_from_slice(&v.public_key);
            }
        }
        Ok(buf)
    }

    fn decode_shard_committees(raw: &[u8]) -> Result<BTreeMap<ShardId, ValidatorSet>, StorageError> {
        const MAGIC: &[u8; 5] = b"SHCM1";
        const MAX_SHARDS: usize = 256;
        const MAX_VALIDATORS_PER_SHARD: usize = 4_096;
        const MAX_PK_LEN: usize = 16_384;

        if raw.len() < 7 || &raw[0..5] != MAGIC {
            return Err(StorageError::SerializationError(
                "Cabecera inválida en shard_committees.bin (esperado SHCM1)".into(),
            ));
        }
        let mut offset = 5usize;
        let shard_count = u16::from_le_bytes(raw[offset..offset + 2].try_into().unwrap()) as usize;
        offset += 2;
        if shard_count == 0 || shard_count > MAX_SHARDS {
            return Err(StorageError::SerializationError(
                "Número de shards fuera de rango en shard_committees.bin".into(),
            ));
        }

        let mut map = BTreeMap::new();
        for _ in 0..shard_count {
            if offset.checked_add(6).map_or(true, |end| end > raw.len()) {
                return Err(StorageError::SerializationError(
                    "Entrada de shard truncada en shard_committees.bin".into(),
                ));
            }
            let sid = ShardId::new(u16::from_le_bytes(raw[offset..offset + 2].try_into().unwrap()));
            offset += 2;
            let val_count = u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            if val_count == 0 || val_count > MAX_VALIDATORS_PER_SHARD {
                return Err(StorageError::SerializationError(
                    "Conteo de validadores inválido en shard_committees.bin".into(),
                ));
            }

            let mut vals = Vec::with_capacity(val_count.min(256));
            for _ in 0..val_count {
                if offset.checked_add(76).map_or(true, |end| end > raw.len()) {
                    return Err(StorageError::SerializationError(
                        "Validador truncado en shard_committees.bin".into(),
                    ));
                }
                let mut id_bytes = [0u8; 64];
                id_bytes.copy_from_slice(&raw[offset..offset + 64]);
                offset += 64;
                let validator_id = Hash512::from_bytes(id_bytes);
                let weight = u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap());
                offset += 8;
                let pk_len = u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap()) as usize;
                offset += 4;
                if pk_len == 0 || pk_len > MAX_PK_LEN {
                    return Err(StorageError::SerializationError(
                        "Longitud de clave pública inválida en shard_committees.bin".into(),
                    ));
                }
                let pk_end = offset.checked_add(pk_len).ok_or_else(|| {
                    StorageError::SerializationError(
                        "Desbordamiento leyendo PK en shard_committees.bin".into(),
                    )
                })?;
                if pk_end > raw.len() {
                    return Err(StorageError::SerializationError(
                        "Clave pública truncada en shard_committees.bin".into(),
                    ));
                }
                let public_key = raw[offset..pk_end].to_vec();
                offset = pk_end;
                let info = ValidatorInfo {
                    validator_id,
                    public_key,
                    weight,
                };
                if !info.is_valid() {
                    return Err(StorageError::SerializationError(
                        "Validador corrupto en shard_committees.bin (validator_id != hash512(pk))".into(),
                    ));
                }
                vals.push(info);
            }
            let vs = ValidatorSet::new(vals).map_err(|e| {
                StorageError::SerializationError(format!(
                    "ValidatorSet inválido en shard_committees.bin para {sid}: {e}"
                ))
            })?;
            if map.insert(sid, vs).is_some() {
                return Err(StorageError::SerializationError(format!(
                    "Shard duplicado {sid} en shard_committees.bin"
                )));
            }
        }
        if offset != raw.len() {
            return Err(StorageError::SerializationError(
                "Bytes residuales al final de shard_committees.bin".into(),
            ));
        }
        Ok(map)
    }

    /// Persiste atómicamente los subcomités multi-shard vigentes (`SHCM1`) con checksum BLAKE3-512 (AUD6-A03, AUD18-A03).
    pub fn save_shard_committees(
        &self,
        committees: &BTreeMap<ShardId, ValidatorSet>,
    ) -> Result<(), StorageError> {
        let buf = Self::encode_shard_committees(committees)?;
        AtomicFile::write_with_checksum(self.shard_committees_path(), &buf)?;
        if let Some(mut manifest) = self.load_commit_manifest()? {
            let ckpt_path = self
                .checkpoint_dir_for(manifest.height.as_u64(), manifest.generation)
                .join("shard_committees.bin");
            AtomicFile::write_with_checksum(ckpt_path, &buf)?;
            if !manifest.has_shard_committees {
                manifest.has_shard_committees = true;
                AtomicFile::write_with_checksum(
                    self.commit_manifest_path(),
                    &manifest.to_bytes(),
                )?;
            }
        }
        Ok(())
    }

    /// Carga y verifica los subcomités multi-shard persistidos (`SHCM1`) desde el checkpoint activo
    /// (`commit_manifest.bin`) o desde la ruta legacy si no está comprometido en el manifiesto (AUD6-A03, AUD18-A03).
    pub fn load_shard_committees(
        &self,
    ) -> Result<Option<BTreeMap<ShardId, ValidatorSet>>, StorageError> {
        if let Some(manifest) = self.load_commit_manifest()? {
            if manifest.has_shard_committees {
                let path = self
                    .checkpoint_dir_for(manifest.height.as_u64(), manifest.generation)
                    .join("shard_committees.bin");
                let raw = AtomicFile::read_with_checksum(path)?;
                return Self::decode_shard_committees(&raw).map(Some);
            }
        }
        let path = self.shard_committees_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = AtomicFile::read_with_checksum(&path)?;
        Self::decode_shard_committees(&raw).map(Some)
    }

    /// Guarda un bloque en disco.
    #[inline]
    pub fn put_block(&self, block: &Block) -> Result<(), StorageError> {
        self.block_store.put_block(block)
    }

    /// Persiste únicamente la cabecera del bloque indexada por altura (A-13 State Sync).
    #[inline]
    pub fn put_block_header(&self, header: &rots_consensus_types::BlockHeader) -> Result<(), StorageError> {
        self.block_store.put_block_header(header)
    }

    /// Guarda un bloque únicamente indexado por hash (para bloques con QC pendientes de finalidad 2-chain).
    #[inline]
    pub fn put_block_by_hash_only(&self, block: &Block) -> Result<(), StorageError> {
        self.block_store.put_block_by_hash_only(block)
    }

    /// Obtiene un bloque por su hash.
    #[inline]
    pub fn get_block_by_hash(&self, hash: &Hash512) -> Result<Block, StorageError> {
        self.block_store.get_block_by_hash(hash)
    }

    /// Obtiene un bloque por su altura.
    #[inline]
    pub fn get_block_by_height(&self, height: BlockHeight) -> Result<Block, StorageError> {
        self.block_store.get_block_by_height(height)
    }

    /// Guarda un certificado QC en disco.
    #[inline]
    pub fn put_qc(&self, qc: &QuorumCertificate) -> Result<(), StorageError> {
        self.qc_store.put_qc(qc)
    }

    /// Obtiene un certificado QC por su vista.
    #[inline]
    pub fn get_qc_by_view(&self, view: ViewNumber) -> Result<QuorumCertificate, StorageError> {
        self.qc_store.get_qc_by_view(view)
    }

    /// Guarda una instantánea del conjunto UTXO (deprecado: usa `snapshot_height = 0`).
    #[deprecated(note = "AUD9-M14: Usar `save_utxo_snapshot_at_height(utxo_set, height)` para recuperación crash-safe con utxo.wal.")]
    #[inline]
    pub fn save_utxo_snapshot(&self, utxo_set: &UtxoSet) -> Result<(), StorageError> {
        self.utxo_store.save_snapshot_at_height(utxo_set, 0)
    }

    /// Guarda una instantánea podada (pruned) del conjunto UTXO en disco omitiendo RangeProofs (deprecado: usa `snapshot_height = 0`).
    #[deprecated(note = "AUD9-M14: Usar `save_utxo_snapshot_pruned_at_height(utxo_set, height)` para recuperación crash-safe con utxo.wal.")]
    #[inline]
    #[allow(deprecated)]
    pub fn save_utxo_snapshot_pruned(&self, utxo_set: &UtxoSet) -> Result<(), StorageError> {
        self.utxo_store.save_snapshot_pruned(utxo_set)
    }

    /// Añade el delta de un bloque finalizado al WAL incremental (`utxo.wal`) en O(bloque).
    #[inline]
    pub fn append_utxo_wal(&self, block: &Block) -> Result<(), StorageError> {
        self.utxo_store.append_block_wal(block)
    }

    /// Carga la instantánea del conjunto UTXO (usa `commit_manifest.bin` si existe, con fallback legacy).
    #[inline]
    pub fn load_utxo_snapshot(&self) -> Result<UtxoSet, StorageError> {
        self.load_utxo_snapshot_with_height_manifest()
            .map(|(set, _)| set)
    }

    /// Carga la instantánea base UTXO y reaplica cualquier bloque pendiente del WAL incremental (`utxo.wal`).
    #[inline]
    pub fn load_utxo_state_with_wal(&self, total_emission_blocks: BlockHeight) -> Result<UtxoSet, StorageError> {
        let (mut set, snapshot_height) = self.load_utxo_snapshot_with_height_manifest()?;
        let _ = self
            .utxo_store
            .replay_wal_into_since(&mut set, total_emission_blocks, snapshot_height)?;
        Ok(set)
    }

    /// Carga la instantánea base UTXO y reaplica el WAL incremental en modo multi-shard,
    /// actualizando `anchored_roots` con los anclajes presentes en el WAL de Shard 0 (AUD4-A02).
    #[inline]
    pub fn load_utxo_state_with_wal_for_shard(
        &self,
        total_emission_blocks: BlockHeight,
        active_shards: u16,
        anchored_roots: &mut HashMap<(ShardId, BlockHeight), Hash512>,
    ) -> Result<UtxoSet, StorageError> {
        let (mut set, snapshot_height) = self.load_utxo_snapshot_with_height_manifest()?;
        let _ = self.utxo_store.replay_wal_into_since_for_shard(
            &mut set,
            total_emission_blocks,
            snapshot_height,
            active_shards,
            anchored_roots,
        )?;
        Ok(set)
    }

    /// Devuelve la altura del snapshot UTXO en disco (`0` si no existe) (AUD16-A04).
    #[inline]
    pub fn utxo_snapshot_height(&self) -> Result<u64, StorageError> {
        self.load_utxo_snapshot_with_height_manifest().map(|(_, h)| h)
    }

    /// Carga el snapshot UTXO verificando que no supere `max_height` y reaplica el WAL incremental
    /// acotado a `max_height` (AUD16-A04).
    #[inline]
    pub fn load_utxo_state_with_wal_checked(
        &self,
        total_emission_blocks: BlockHeight,
        max_height: BlockHeight,
    ) -> Result<(UtxoSet, u64), StorageError> {
        let (mut set, snapshot_height) = self.load_utxo_snapshot_with_height_manifest()?;
        if snapshot_height > max_height.as_u64() {
            return Err(StorageError::CorruptedData(format!(
                "Snapshot UTXO adelantado respecto a metadata (snapshot_height={}, metadata_height={})",
                snapshot_height,
                max_height.as_u64()
            )));
        }
        let _ = self.utxo_store.replay_wal_into_since_bounded(
            &mut set,
            total_emission_blocks,
            snapshot_height,
            Some(max_height.as_u64()),
        )?;
        Ok((set, snapshot_height))
    }

    /// Carga el snapshot UTXO en modo multi-shard verificando que no supere `max_height` y reaplica
    /// el WAL incremental acotado a `max_height` (AUD16-A04).
    #[inline]
    pub fn load_utxo_state_with_wal_for_shard_checked(
        &self,
        total_emission_blocks: BlockHeight,
        max_height: BlockHeight,
        active_shards: u16,
        anchored_roots: &mut HashMap<(ShardId, BlockHeight), Hash512>,
    ) -> Result<(UtxoSet, u64), StorageError> {
        let (mut set, snapshot_height) = self.load_utxo_snapshot_with_height_manifest()?;
        if snapshot_height > max_height.as_u64() {
            return Err(StorageError::CorruptedData(format!(
                "Snapshot UTXO adelantado respecto a metadata (snapshot_height={}, metadata_height={})",
                snapshot_height,
                max_height.as_u64()
            )));
        }
        let _ = self.utxo_store.replay_wal_into_since_for_shard_bounded(
            &mut set,
            total_emission_blocks,
            snapshot_height,
            Some(max_height.as_u64()),
            active_shards,
            anchored_roots,
        )?;
        Ok((set, snapshot_height))
    }

    /// Guarda una instantánea UTXO registrando explícitamente su altura de bloque para crash-safe WAL.
    #[inline]
    pub fn save_utxo_snapshot_at_height(
        &self,
        utxo_set: &UtxoSet,
        height: u64,
    ) -> Result<(), StorageError> {
        self.utxo_store.save_snapshot_at_height(utxo_set, height)
    }

    /// Guarda una instantánea UTXO podada (sin `RangeProof`s) y comprimida con `zstd` a una altura específica.
    #[inline]
    pub fn save_utxo_snapshot_pruned_at_height(
        &self,
        utxo_set: &UtxoSet,
        height: u64,
    ) -> Result<(), StorageError> {
        self.utxo_store
            .save_snapshot_pruned_at_height(utxo_set, height)
    }

    /// Añade un bloque finalizado al WAL incluyendo la porción de recompensas recicladas.
    #[inline]
    pub fn append_utxo_wal_with_recycling(
        &self,
        block: &Block,
        recycled_portion: rots_types::Amount,
    ) -> Result<(), StorageError> {
        self.utxo_store
            .append_block_wal_with_recycling(block, recycled_portion)
    }

    /// Guarda los metadatos consolidados de la cadena.
    #[inline]
    pub fn save_metadata(&self, meta: &ChainMetadata) -> Result<(), StorageError> {
        self.meta_store.save_metadata(meta)
    }

    /// Carga los metadatos de la cadena combinando `commit_manifest.bin` y `meta/chain.meta`,
    /// devolviendo siempre el registro más reciente por `(highest_height, highest_view)`
    /// (priorizando `legacy_meta` en empate de altura).
    pub fn load_metadata(&self) -> Result<Option<ChainMetadata>, StorageError> {
        let manifest_meta = if let Some(manifest) = self.load_commit_manifest()? {
            if manifest.has_metadata {
                let path = self
                    .checkpoint_dir_for(manifest.height.as_u64(), manifest.generation)
                    .join("chain.meta");
                let raw = AtomicFile::read_with_checksum(path)?;
                Some(MetaStore::decode_metadata_bytes(&raw)?)
            } else {
                None
            }
        } else {
            None
        };
        let legacy_meta = self.meta_store.load_metadata()?;
        match (manifest_meta, legacy_meta) {
            (Some(m), Some(l)) => {
                if l.highest_height > m.highest_height
                    || (l.highest_height == m.highest_height && l.highest_view >= m.highest_view)
                {
                    Ok(Some(l))
                } else {
                    Ok(Some(m))
                }
            }
            (Some(m), None) => Ok(Some(m)),
            (None, Some(l)) => Ok(Some(l)),
            (None, None) => Ok(None),
        }
    }

    /// Guarda el estado de las reglas de seguridad SafeNode (SafetyRules).
    #[inline]
    pub fn save_safety_state(&self, state: &SafetyState) -> Result<(), StorageError> {
        self.safety_store.save_safety_state(state)
    }

    /// Carga el estado de las reglas de seguridad SafeNode (SafetyRules).
    #[inline]
    pub fn load_safety_state(&self) -> Result<Option<SafetyState>, StorageError> {
        self.safety_store.load_safety_state()
    }

    /// Retorna la ruta al archivo de persistencia de SafetyRules.
    #[inline]
    pub fn safety_rules_path(&self) -> PathBuf {
        self.safety_store.safety_path()
    }

    /// Guarda una instantánea completa del estado de cuentas consolidadas.
    #[inline]
    pub fn save_account_snapshot(&self, accounts: &HashMap<Hash512, AccountEntry>) -> Result<(), StorageError> {
        self.account_store.save_snapshot(accounts)
    }

    /// Carga la instantánea del estado de cuentas consolidadas desde disco
    /// (usa `commit_manifest.bin` si existe con `has_accounts`).
    pub fn load_account_snapshot(&self) -> Result<HashMap<Hash512, AccountEntry>, StorageError> {
        if let Some(manifest) = self.load_commit_manifest()? {
            if manifest.has_accounts {
                let path = self
                    .checkpoint_dir_for(manifest.height.as_u64(), manifest.generation)
                    .join("accounts.snapshot");
                let raw = AtomicFile::read_with_checksum(path)?;
                return AccountStore::decode_snapshot_bytes(&raw);
            }
        }
        self.account_store.load_snapshot()
    }

    /// Obtiene el registro consolidado de una cuenta individual en O(1).
    #[inline]
    pub fn get_account(&self, address: &Hash512) -> Result<Option<AccountEntry>, StorageError> {
        self.account_store.get_account(address)
    }

    /// Guarda el registro consolidado de una cuenta individual.
    #[inline]
    pub fn put_account(&self, address: &Hash512, entry: &AccountEntry) -> Result<(), StorageError> {
        self.account_store.put_account(address, entry)
    }

    /// Ejecuta la poda rodante de bloques según la política configurada (por defecto 31 días = 267.840 bloques).
    pub fn prune_blocks(&self, current_height: BlockHeight, policy: &PruningPolicy) -> Result<PruneReport, StorageError> {
        if let Some(threshold) = policy.calculate_prune_threshold(current_height) {
            self.block_store.prune_blocks_before(threshold)
        } else {
            Ok(PruneReport {
                pruned_count: 0,
                pruned_before_height: BlockHeight::new(0),
                oldest_retained_height: BlockHeight::new(0),
            })
        }
    }

    /// Obtiene la cabecera de un bloque por su altura (disponible permanentemente aun si el bloque fue podado).
    #[inline]
    pub fn get_block_header_by_height(&self, height: BlockHeight) -> Result<BlockHeader, StorageError> {
        self.block_store.get_block_header_by_height(height)
    }

    /// Comprueba si el cuerpo de transacciones de un bloque fue podado.
    #[inline]
    pub fn is_block_pruned(&self, height: BlockHeight) -> bool {
        self.block_store.is_block_pruned(height)
    }

    /// Obtiene la altura del último bloque podado.
    #[inline]
    pub fn get_last_pruned_height(&self) -> Result<Option<BlockHeight>, StorageError> {
        self.block_store.get_last_pruned_height()
    }

    /// Persiste el estado completo del pool de staking en disco.
    #[inline]
    pub fn save_staking_pool(&self, pool: &StakingPool) -> Result<(), StorageError> {
        self.staking_store.save(pool)
    }

    /// Carga el estado persistido del pool de staking desde disco (si existe)
    /// (usa `commit_manifest.bin` si existe con `has_staking`).
    pub fn load_staking_pool(&self) -> Result<Option<StakingPool>, StorageError> {
        if let Some(manifest) = self.load_commit_manifest()? {
            if manifest.has_staking {
                let path = self
                    .checkpoint_dir_for(manifest.height.as_u64(), manifest.generation)
                    .join("staking.snapshot");
                let raw = AtomicFile::read_with_checksum(path)?;
                return StakingStore::decode_bytes(&raw).map(Some);
            }
        }
        self.staking_store.load()
    }

    /// Exporta los bytes crudos podados del snapshot UTXO para State Sync sin alterar el estado en disco ni el WAL.
    pub fn export_utxo_snapshot_bytes(&self, utxo_set: &UtxoSet) -> Result<Vec<u8>, StorageError> {
        self.export_utxo_snapshot_bytes_at_height(utxo_set, 0)
    }

    /// Exporta los bytes crudos podados del snapshot UTXO etiquetados con la altura exacta del bloque.
    pub fn export_utxo_snapshot_bytes_at_height(
        &self,
        utxo_set: &UtxoSet,
        height: u64,
    ) -> Result<Vec<u8>, StorageError> {
        let mut pruned = utxo_set.clone();
        pruned.prune_range_proofs();
        UtxoStore::encode_snapshot_bytes(&pruned, height)
    }

    /// Valida estrictamente en memoria un snapshot UTXO recibido por State Sync contra `expected_state_root`
    /// **ANTES** de sobrescribir disco o borrar `utxo.wal` (cierra C-STOR-01).
    pub fn import_utxo_snapshot_bytes_verified(
        &self,
        payload: &[u8],
        expected_state_root: &Hash512,
        snapshot_height: u64,
    ) -> Result<UtxoSet, StorageError> {
        let (decoded, _declared_height) = UtxoStore::decode_snapshot_bytes(payload)?;
        let actual_root = decoded.state_root();
        if &actual_root != expected_state_root {
            return Err(StorageError::ChecksumMismatch {
                expected: Box::new(*expected_state_root),
                actual: Box::new(actual_root),
            });
        }
        let encoded = UtxoStore::encode_snapshot_bytes(&decoded, snapshot_height)?;
        let path = self.utxo_store.snapshot_path();
        AtomicFile::write_with_checksum(path, &encoded)?;
        let wal = self.utxo_store.wal_path();
        if wal.exists() {
            std::fs::remove_file(&wal)?;
            #[cfg(unix)]
            if let Some(parent) = wal.parent() {
                let dir = std::fs::File::open(parent)?;
                dir.sync_all()?;
            }
        }
        Ok(decoded)
    }

    /// Decodifica un snapshot UTXO en memoria sin escribir a disco (usar `import_utxo_snapshot_bytes_verified` para persistir).
    pub fn decode_utxo_snapshot_bytes(&self, payload: &[u8]) -> Result<(UtxoSet, u64), StorageError> {
        UtxoStore::decode_snapshot_bytes(payload)
    }

    /// Persiste un snapshot UTXO ya verificado contra el state_root global (UTXO + Staking + Cuentas)
    /// y elimina el `utxo.wal` obsoleto.
    pub fn commit_verified_utxo_snapshot(
        &self,
        utxo_set: &UtxoSet,
        snapshot_height: u64,
    ) -> Result<(), StorageError> {
        let encoded = UtxoStore::encode_snapshot_bytes(utxo_set, snapshot_height)?;
        let path = self.utxo_store.snapshot_path();
        AtomicFile::write_with_checksum(path, &encoded)?;
        let wal = self.utxo_store.wal_path();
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

    fn encode_anchored_receipts_roots(
        roots: &std::collections::HashMap<(rots_consensus_types::ShardId, BlockHeight), Hash512>,
    ) -> Result<Vec<u8>, StorageError> {
        let mut entries: Vec<(u16, u64, Hash512)> = roots
            .iter()
            .map(|((sid, h), r)| (sid.as_u16(), h.as_u64(), *r))
            .collect();
        entries.sort_unstable_by_key(|(sid, h, _)| (*sid, *h));
        let count = u32::try_from(entries.len()).map_err(|_| {
            StorageError::SerializationError("Demasiadas entradas en anchored_receipts_roots".into())
        })?;
        let mut buf = Vec::with_capacity(8 + entries.len() * 74);
        buf.extend_from_slice(b"ANCR");
        buf.extend_from_slice(&count.to_le_bytes());
        for (sid, h, root) in entries {
            buf.extend_from_slice(&sid.to_le_bytes());
            buf.extend_from_slice(&h.to_le_bytes());
            buf.extend_from_slice(root.as_bytes());
        }
        Ok(buf)
    }

    #[allow(clippy::type_complexity)]
    fn decode_anchored_receipts_roots(
        raw: &[u8],
    ) -> Result<std::collections::HashMap<(rots_consensus_types::ShardId, BlockHeight), Hash512>, StorageError> {
        if raw.len() < 8 || &raw[0..4] != b"ANCR" {
            return Err(StorageError::SerializationError(
                "Cabecera inválida en anchored_roots.bin (se esperaba ANCR)".into(),
            ));
        }
        let count = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
        let expected_len = 8usize
            .checked_add(count.saturating_mul(74))
            .ok_or_else(|| StorageError::SerializationError("Overflow en anchored_roots.bin".into()))?;
        if raw.len() != expected_len {
            return Err(StorageError::SerializationError(
                "Longitud inválida en anchored_roots.bin".into(),
            ));
        }
        let mut map = std::collections::HashMap::with_capacity(count);
        let mut off = 8usize;
        for _ in 0..count {
            let sid = rots_consensus_types::ShardId::new(u16::from_le_bytes(
                raw[off..off + 2].try_into().unwrap(),
            ));
            let h = BlockHeight::new(u64::from_le_bytes(
                raw[off + 2..off + 10].try_into().unwrap(),
            ));
            let root = Hash512::try_from_slice(&raw[off + 10..off + 74])
                .map_err(|e| StorageError::SerializationError(e.to_string()))?;
            off += 74;
            map.insert((sid, h), root);
        }
        Ok(map)
    }

    /// AUD9-M17: Persiste atómicamente el índice `anchored_receipts_roots` (`ANCR`) para arranque O(1) en modo multi-shard.
    pub fn save_anchored_receipts_roots(
        &self,
        roots: &std::collections::HashMap<(rots_consensus_types::ShardId, BlockHeight), Hash512>,
    ) -> Result<(), StorageError> {
        let buf = Self::encode_anchored_receipts_roots(roots)?;
        let path = self.base_dir.join("anchored_roots.bin");
        AtomicFile::write_with_checksum(path, &buf)
    }

    /// AUD9-M17: Carga en O(1) el índice `anchored_receipts_roots` (`ANCR`), o `Ok(None)` si aún no existe en disco
    /// (usa `commit_manifest.bin` si existe con `has_anchored_roots`).
    #[allow(clippy::type_complexity)]
    pub fn load_anchored_receipts_roots(
        &self,
    ) -> Result<Option<std::collections::HashMap<(rots_consensus_types::ShardId, BlockHeight), Hash512>>, StorageError> {
        if let Some(manifest) = self.load_commit_manifest()? {
            if manifest.has_anchored_roots {
                let path = self
                    .checkpoint_dir_for(manifest.height.as_u64(), manifest.generation)
                    .join("anchored_roots.bin");
                let raw = AtomicFile::read_with_checksum(path)?;
                return Self::decode_anchored_receipts_roots(&raw).map(Some);
            }
        }
        let path = self.base_dir.join("anchored_roots.bin");
        if !path.exists() {
            return Ok(None);
        }
        let raw = AtomicFile::read_with_checksum(path)?;
        Self::decode_anchored_receipts_roots(&raw).map(Some)
    }

    fn epoch_entropy_snapshot_path(&self) -> PathBuf {
        self.shard_root_dir().join("epoch_entropy_snapshot.bin")
    }

    fn encode_epoch_entropy_snapshot(
        height: BlockHeight,
        epoch_hashes: &[Hash512],
        epoch_qc_entropy: &[Hash512],
    ) -> Result<Vec<u8>, StorageError> {
        const MAGIC: &[u8; 4] = b"REE1";
        const MAX_ENTRIES: usize = 65_536;

        if epoch_hashes.len() > MAX_ENTRIES || epoch_qc_entropy.len() > MAX_ENTRIES {
            return Err(StorageError::SerializationError(
                "Entropía de época excede el límite máximo permitido".into(),
            ));
        }

        let hashes_len = u32::try_from(epoch_hashes.len()).map_err(|_| {
            StorageError::SerializationError("Demasiados hashes en entropía de época".into())
        })?;
        let qc_len = u32::try_from(epoch_qc_entropy.len()).map_err(|_| {
            StorageError::SerializationError("Demasiadas entradas QC en entropía de época".into())
        })?;

        let payload_len = 20usize
            .checked_add((epoch_hashes.len() + epoch_qc_entropy.len()).saturating_mul(64))
            .ok_or_else(|| {
                StorageError::SerializationError("Overflow al serializar entropía de época".into())
            })?;
        let mut buf = Vec::with_capacity(payload_len);
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&height.as_u64().to_le_bytes());
        buf.extend_from_slice(&hashes_len.to_le_bytes());
        buf.extend_from_slice(&qc_len.to_le_bytes());
        for h in epoch_hashes {
            buf.extend_from_slice(h.as_bytes());
        }
        for q in epoch_qc_entropy {
            buf.extend_from_slice(q.as_bytes());
        }
        Ok(buf)
    }

    #[allow(clippy::type_complexity)]
    fn decode_epoch_entropy_snapshot(
        raw: &[u8],
    ) -> Result<(BlockHeight, Vec<Hash512>, Vec<Hash512>), StorageError> {
        const MAGIC: &[u8; 4] = b"REE1";
        const MAX_ENTRIES: usize = 65_536;

        if raw.len() < 20 || &raw[0..4] != MAGIC {
            return Err(StorageError::SerializationError(
                "Cabecera inválida en epoch_entropy_snapshot.bin (se esperaba REE1)".into(),
            ));
        }

        let height = BlockHeight::new(u64::from_le_bytes(raw[4..12].try_into().unwrap()));
        let hashes_len = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        let qc_len = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;

        if hashes_len > MAX_ENTRIES || qc_len > MAX_ENTRIES {
            return Err(StorageError::SerializationError(
                "Cantidad de entradas de entropía excede el límite anti-OOM".into(),
            ));
        }

        let total_entries = hashes_len
            .checked_add(qc_len)
            .ok_or_else(|| StorageError::SerializationError("Overflow en epoch_entropy_snapshot.bin".into()))?;
        let expected_len = total_entries
            .checked_mul(64)
            .and_then(|n| n.checked_add(20))
            .ok_or_else(|| StorageError::SerializationError("Overflow en epoch_entropy_snapshot.bin".into()))?;
        if raw.len() != expected_len {
            return Err(StorageError::SerializationError(
                "Longitud inválida en epoch_entropy_snapshot.bin".into(),
            ));
        }

        let mut offset = 20usize;
        let mut epoch_hashes = Vec::with_capacity(hashes_len);
        for _ in 0..hashes_len {
            epoch_hashes.push(
                Hash512::try_from_slice(&raw[offset..offset + 64])
                    .map_err(|e| StorageError::SerializationError(e.to_string()))?,
            );
            offset += 64;
        }
        let mut epoch_qc_entropy = Vec::with_capacity(qc_len);
        for _ in 0..qc_len {
            epoch_qc_entropy.push(
                Hash512::try_from_slice(&raw[offset..offset + 64])
                    .map_err(|e| StorageError::SerializationError(e.to_string()))?,
            );
            offset += 64;
        }

        Ok((height, epoch_hashes, epoch_qc_entropy))
    }

    /// AUD15-A01: Persiste atómicamente la instantánea de entropía de época (`REE1`)
    /// con checksum BLAKE3-512 para sobrevivir reinicios tras un State Sync `RSN2`.
    pub fn save_epoch_entropy_snapshot(
        &self,
        height: BlockHeight,
        epoch_hashes: &[Hash512],
        epoch_qc_entropy: &[Hash512],
    ) -> Result<(), StorageError> {
        let buf = Self::encode_epoch_entropy_snapshot(height, epoch_hashes, epoch_qc_entropy)?;
        AtomicFile::write_with_checksum(self.epoch_entropy_snapshot_path(), &buf)
    }

    /// AUD15-A01: Carga y verifica fail-closed la instantánea de entropía de época (`REE1`)
    /// (usa `commit_manifest.bin` si existe con `has_epoch_entropy`).
    #[allow(clippy::type_complexity)]
    pub fn load_epoch_entropy_snapshot(
        &self,
    ) -> Result<Option<(BlockHeight, Vec<Hash512>, Vec<Hash512>)>, StorageError> {
        if let Some(manifest) = self.load_commit_manifest()? {
            if manifest.has_epoch_entropy {
                let path = self
                    .checkpoint_dir_for(manifest.height.as_u64(), manifest.generation)
                    .join("epoch_entropy_snapshot.bin");
                let raw = AtomicFile::read_with_checksum(path)?;
                return Self::decode_epoch_entropy_snapshot(&raw).map(Some);
            }
        }
        let path = self.epoch_entropy_snapshot_path();
        if !path.exists() {
            return Ok(None);
        }

        let raw = AtomicFile::read_with_checksum(path)?;
        Self::decode_epoch_entropy_snapshot(&raw).map(Some)
    }

    /// AUD15-A01: Elimina la instantánea de entropía de época tanto en ruta legacy como en el checkpoint activo.
    pub fn clear_epoch_entropy_snapshot(&self) -> Result<(), StorageError> {
        let path = self.epoch_entropy_snapshot_path();
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StorageError::from(e)),
        }
        if let Some(mut manifest) = self.load_commit_manifest()? {
            if manifest.has_epoch_entropy {
                let ckpt_path = self
                    .checkpoint_dir_for(manifest.height.as_u64(), manifest.generation)
                    .join("epoch_entropy_snapshot.bin");
                manifest.has_epoch_entropy = false;
                AtomicFile::write_with_checksum(
                    self.commit_manifest_path(),
                    &manifest.to_bytes(),
                )?;
                match std::fs::remove_file(ckpt_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(StorageError::from(e)),
                }
            }
        }
        Ok(())
    }

    fn checkpoints_root_dir(&self) -> PathBuf {
        self.shard_root_dir().join("checkpoints")
    }

    fn checkpoint_dir_name(height: u64, generation: u32) -> String {
        if generation == 0 {
            format!("h_{height:020}")
        } else {
            format!("h_{height:020}_g{generation:04}")
        }
    }

    fn checkpoint_dir_for(&self, height: u64, generation: u32) -> PathBuf {
        self.checkpoints_root_dir()
            .join(Self::checkpoint_dir_name(height, generation))
    }

    fn staging_generation_for_height(&self, height: u64) -> Result<u32, StorageError> {
        match self.load_commit_manifest()? {
            Some(manifest) if manifest.height.as_u64() == height => manifest
                .generation
                .checked_add(1)
                .ok_or_else(|| {
                    StorageError::SerializationError(format!(
                        "Overflow de generación de checkpoint en altura {height}"
                    ))
                }),
            _ => Ok(0),
        }
    }

    fn commit_manifest_path(&self) -> PathBuf {
        self.shard_root_dir().join("commit_manifest.bin")
    }

    /// Carga y verifica `commit_manifest.bin` si existe en disco (AUD17-A01/A02, AUD18-A03).
    pub fn load_commit_manifest(&self) -> Result<Option<CommitManifest>, StorageError> {
        let path = self.commit_manifest_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = AtomicFile::read_with_checksum(path)?;
        CommitManifest::from_bytes(&raw).map(Some)
    }

    fn load_utxo_snapshot_with_height_manifest(&self) -> Result<(UtxoSet, u64), StorageError> {
        if let Some(manifest) = self.load_commit_manifest()? {
            let path = self
                .checkpoint_dir_for(manifest.height.as_u64(), manifest.generation)
                .join("utxo_set.snapshot");
            let raw = AtomicFile::read_with_checksum(path)?;
            return UtxoStore::decode_snapshot_bytes(&raw);
        }
        self.utxo_store.load_snapshot_with_height()
    }

    /// Guarda el snapshot UTXO (podado) en staging versionado para `commit_atomic_checkpoint` (AUD17-A01, AUD18-A03).
    pub fn save_utxo_snapshot_staged(
        &self,
        utxo_set: &UtxoSet,
        height: u64,
    ) -> Result<(), StorageError> {
        let mut pruned = utxo_set.clone();
        pruned.prune_range_proofs();
        let encoded = UtxoStore::encode_snapshot_bytes(&pruned, height)?;
        let gen = self.staging_generation_for_height(height)?;
        let path = self
            .checkpoint_dir_for(height, gen)
            .join("utxo_set.snapshot");
        AtomicFile::write_with_checksum(path, &encoded)
    }

    /// Guarda el snapshot UTXO completo (sin podar) en staging versionado para `commit_atomic_checkpoint`.
    pub fn save_utxo_snapshot_full_staged(
        &self,
        utxo_set: &UtxoSet,
        height: u64,
    ) -> Result<(), StorageError> {
        let encoded = UtxoStore::encode_snapshot_bytes(utxo_set, height)?;
        let gen = self.staging_generation_for_height(height)?;
        let path = self
            .checkpoint_dir_for(height, gen)
            .join("utxo_set.snapshot");
        AtomicFile::write_with_checksum(path, &encoded)
    }

    /// Guarda `StakingPool` en el directorio versionado de `(height, generation)` (AUD17-A01, AUD18-A03).
    pub fn save_staking_pool_at_height(
        &self,
        pool: &StakingPool,
        height: u64,
    ) -> Result<(), StorageError> {
        let encoded = StakingStore::encode_bytes(pool);
        let gen = self.staging_generation_for_height(height)?;
        let path = self
            .checkpoint_dir_for(height, gen)
            .join("staking.snapshot");
        AtomicFile::write_with_checksum(path, &encoded)
    }

    /// Guarda la instantánea de cuentas en el directorio versionado de `(height, generation)` (AUD17-A01, AUD18-A03).
    pub fn save_account_snapshot_at_height(
        &self,
        accounts: &HashMap<Hash512, AccountEntry>,
        height: u64,
    ) -> Result<(), StorageError> {
        let encoded = AccountStore::encode_snapshot_bytes(accounts);
        let gen = self.staging_generation_for_height(height)?;
        let path = self
            .checkpoint_dir_for(height, gen)
            .join("accounts.snapshot");
        AtomicFile::write_with_checksum(path, &encoded)
    }

    /// Guarda `anchored_receipts_roots` en el directorio versionado de `(height, generation)` (AUD17-A01, AUD18-A03).
    pub fn save_anchored_receipts_roots_at_height(
        &self,
        roots: &HashMap<(ShardId, BlockHeight), Hash512>,
        height: u64,
    ) -> Result<(), StorageError> {
        let encoded = Self::encode_anchored_receipts_roots(roots)?;
        let gen = self.staging_generation_for_height(height)?;
        let path = self
            .checkpoint_dir_for(height, gen)
            .join("anchored_roots.bin");
        AtomicFile::write_with_checksum(path, &encoded)
    }

    /// Guarda `epoch_entropy_snapshot` en el directorio versionado de `(height, generation)` (AUD17-A01, AUD18-A03).
    pub fn save_epoch_entropy_snapshot_at_height(
        &self,
        height: BlockHeight,
        epoch_hashes: &[Hash512],
        epoch_qc_entropy: &[Hash512],
    ) -> Result<(), StorageError> {
        let encoded = Self::encode_epoch_entropy_snapshot(height, epoch_hashes, epoch_qc_entropy)?;
        let h = height.as_u64();
        let gen = self.staging_generation_for_height(h)?;
        let path = self
            .checkpoint_dir_for(h, gen)
            .join("epoch_entropy_snapshot.bin");
        AtomicFile::write_with_checksum(path, &encoded)
    }

    /// Guarda `ShardControlState` (`SHCS2`) en el directorio versionado de `(height, generation)` (AUD18-A03).
    pub fn save_shard_control_state_at_height(
        &self,
        state: &rots_consensus_types::ShardControlState,
        height: u64,
    ) -> Result<(), StorageError> {
        let bytes = state.to_bytes();
        let gen = self.staging_generation_for_height(height)?;
        let path = self
            .checkpoint_dir_for(height, gen)
            .join("shard_control.bin");
        AtomicFile::write_with_checksum(path, &bytes)
    }

    /// Guarda `shard_committees` (`SHCM1`) en el directorio versionado de `(height, generation)` (AUD18-A03).
    pub fn save_shard_committees_at_height(
        &self,
        committees: &BTreeMap<ShardId, ValidatorSet>,
        height: u64,
    ) -> Result<(), StorageError> {
        let buf = Self::encode_shard_committees(committees)?;
        let gen = self.staging_generation_for_height(height)?;
        let path = self
            .checkpoint_dir_for(height, gen)
            .join("shard_committees.bin");
        AtomicFile::write_with_checksum(path, &buf)
    }

    /// Guarda `ChainMetadata` en el directorio versionado de `(height, generation)` (AUD17-A01, AUD18-A03).
    pub fn save_metadata_at_height(
        &self,
        meta: &ChainMetadata,
        height: u64,
    ) -> Result<(), StorageError> {
        let encoded = MetaStore::encode_metadata_bytes(meta);
        let gen = self.staging_generation_for_height(height)?;
        let path = self.checkpoint_dir_for(height, gen).join("chain.meta");
        AtomicFile::write_with_checksum(path, &encoded)
    }

    /// Consolida atómicamente un checkpoint versionado escribiendo `commit_manifest.bin` con checksum,
    /// truncando/eliminando el `utxo.wal` obsoleto y limpiando directorios de checkpoints previos (AUD17-A01/A02, AUD18-A03).
    pub fn commit_atomic_checkpoint(
        &self,
        height: BlockHeight,
        meta: Option<&ChainMetadata>,
    ) -> Result<CommitManifest, StorageError> {
        let h = height.as_u64();
        let gen = self.staging_generation_for_height(h)?;
        let dir = self.checkpoint_dir_for(h, gen);
        let utxo_path = dir.join("utxo_set.snapshot");
        if !utxo_path.exists() {
            return Err(StorageError::SerializationError(format!(
                "No se encontró utxo_set.snapshot staged para commit atómico en altura {h} (gen {gen})"
            )));
        }

        if let Some(m) = meta {
            self.save_metadata_at_height(m, h)?;
        }

        // Preservar artefactos auxiliares del checkpoint anterior o rutas legacy antes de consolidar
        // y limpiar directorios previos (evita pérdida de estado en checkpoints parciales).
        let prev_manifest = self.load_commit_manifest()?;
        let prev_dir = prev_manifest
            .as_ref()
            .map(|pm| self.checkpoint_dir_for(pm.height.as_u64(), pm.generation));
        let auxiliary_artifacts: [(&str, bool, PathBuf); 6] = [
            (
                "staking.snapshot",
                prev_manifest.as_ref().is_some_and(|pm| pm.has_staking),
                self.shard_root_dir().join("state").join("staking.snapshot"),
            ),
            (
                "accounts.snapshot",
                prev_manifest.as_ref().is_some_and(|pm| pm.has_accounts),
                self.shard_root_dir().join("state").join("accounts.snapshot"),
            ),
            (
                "anchored_roots.bin",
                prev_manifest.as_ref().is_some_and(|pm| pm.has_anchored_roots),
                self.base_dir.join("anchored_roots.bin"),
            ),
            (
                "epoch_entropy_snapshot.bin",
                prev_manifest.as_ref().is_some_and(|pm| pm.has_epoch_entropy),
                self.epoch_entropy_snapshot_path(),
            ),
            (
                "shard_control.bin",
                prev_manifest.as_ref().is_some_and(|pm| pm.has_shard_control),
                self.shard_control_path(),
            ),
            (
                "shard_committees.bin",
                prev_manifest.as_ref().is_some_and(|pm| pm.has_shard_committees),
                self.shard_committees_path(),
            ),
        ];
        for (filename, prev_has, legacy_path) in auxiliary_artifacts {
            let dst = dir.join(filename);
            if dst.exists() {
                continue;
            }
            let src = if prev_has {
                prev_dir
                    .as_ref()
                    .map(|p| p.join(filename))
                    .filter(|p| p.exists())
                    .or_else(|| legacy_path.exists().then_some(legacy_path))
            } else {
                legacy_path.exists().then_some(legacy_path)
            };
            if let Some(src_path) = src {
                let raw = AtomicFile::read_with_checksum(src_path)?;
                AtomicFile::write_with_checksum(dst, &raw)?;
            }
        }

        let manifest = CommitManifest {
            height,
            utxo_height: h,
            generation: gen,
            has_staking: dir.join("staking.snapshot").exists(),
            has_accounts: dir.join("accounts.snapshot").exists(),
            has_anchored_roots: dir.join("anchored_roots.bin").exists(),
            has_epoch_entropy: dir.join("epoch_entropy_snapshot.bin").exists(),
            has_metadata: dir.join("chain.meta").exists(),
            has_shard_control: dir.join("shard_control.bin").exists(),
            has_shard_committees: dir.join("shard_committees.bin").exists(),
        };

        // Único punto de commit atómico en disco.
        AtomicFile::write_with_checksum(self.commit_manifest_path(), &manifest.to_bytes())?;

        // Espejar metadata en ruta legacy solo DESPUÉS de comprometer commit_manifest.bin.
        if let Some(m) = meta {
            let _ = self.meta_store.save_metadata(m);
        }

        // Limpiar WAL obsoleto ya cubierto por el snapshot comprometido.
        let wal = self.utxo_store.wal_path();
        if wal.exists() {
            let _ = std::fs::remove_file(&wal);
            #[cfg(unix)]
            if let Some(parent) = wal.parent() {
                if let Ok(parent_dir) = std::fs::File::open(parent) {
                    let _ = parent_dir.sync_all();
                }
            }
        }

        // Limpiar versiones anteriores del directorio checkpoints/.
        let current_name = Self::checkpoint_dir_name(h, gen);
        let root = self.checkpoints_root_dir();
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy() != current_name {
                    let path = entry.path();
                    if path.is_dir() {
                        let _ = std::fs::remove_dir_all(path);
                    } else {
                        let _ = std::fs::remove_file(path);
                    }
                }
            }
        }

        Ok(manifest)
    }
}

#[cfg(test)]
mod shard_storage_tests {
    use super::*;

    #[test]
    fn test_database_shard_prefixed_isolation() {
        let dir = std::env::temp_dir().join(format!(
            "rots_shard_db_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db0 = Database::open_for_shard(&dir, 0).expect("open shard 0");
        let db1 = Database::open_for_shard(&dir, 1).expect("open shard 1");
        assert_eq!(db0.shard_id(), 0);
        assert_eq!(db1.shard_id(), 1);

        let qc0 = QuorumCertificate {
            block_hash: Hash512::from_bytes([0x10; 64]),
            view: ViewNumber::new(5),
            height: BlockHeight::new(5),
            signatures: Vec::new(),
        };
        let qc1 = QuorumCertificate {
            block_hash: Hash512::from_bytes([0x20; 64]),
            view: ViewNumber::new(5),
            height: BlockHeight::new(5),
            signatures: Vec::new(),
        };

        db0.put_qc(&qc0).expect("put qc0");
        db1.put_qc(&qc1).expect("put qc1");

        assert_eq!(db0.get_qc_by_view(ViewNumber::new(5)).unwrap(), qc0);
        assert_eq!(db1.get_qc_by_view(ViewNumber::new(5)).unwrap(), qc1);

        drop(db0);
        drop(db1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_aud6_a03_shard_committees_shcm1_roundtrip_and_tamper_rejected() {
        let dir = std::env::temp_dir().join(format!(
            "rots_shcm1_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db = Database::open(&dir).expect("open db");
        assert!(db.load_shard_committees().unwrap().is_none());

        let vs0 = ValidatorSet::new(vec![
            ValidatorInfo::from_public_key(vec![0x11; 32], 100),
            ValidatorInfo::from_public_key(vec![0x22; 32], 200),
        ])
        .unwrap();
        let vs1 = ValidatorSet::new(vec![
            ValidatorInfo::from_public_key(vec![0x33; 32], 300),
        ])
        .unwrap();
        let mut committees = BTreeMap::new();
        committees.insert(ShardId::new(0), vs0);
        committees.insert(ShardId::new(1), vs1);

        db.save_shard_committees(&committees).expect("save SHCM1");
        let loaded = db.load_shard_committees().expect("load SHCM1").unwrap();
        assert_eq!(loaded, committees);

        // Alterar 1 byte -> debe fallar por ChecksumMismatch
        let path = dir.join("shard_committees.bin");
        let mut raw = std::fs::read(&path).unwrap();
        raw[0] ^= 0xFF;
        std::fs::write(&path, &raw).unwrap();
        assert!(db.load_shard_committees().is_err());

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_aud9_m17_anchored_receipts_roots_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "rots_ancr_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db = Database::open(&dir).expect("open db");
        assert!(db.load_anchored_receipts_roots().unwrap().is_none());

        let mut roots = std::collections::HashMap::new();
        roots.insert(
            (ShardId::BEACON, BlockHeight::new(5)),
            rots_crypto_hash::hash512(b"beacon_root_5"),
        );
        roots.insert(
            (ShardId::new(1), BlockHeight::new(7)),
            rots_crypto_hash::hash512(b"shard1_root_7"),
        );
        db.save_anchored_receipts_roots(&roots).expect("save ANCR");
        let loaded = db.load_anchored_receipts_roots().expect("load ANCR").unwrap();
        assert_eq!(loaded, roots);

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_aud15_a01_epoch_entropy_snapshot_roundtrip_tamper_and_clear() {
        let dir = std::env::temp_dir().join(format!(
            "rots_ree1_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db = Database::open(&dir).expect("open db");
        assert!(db.load_epoch_entropy_snapshot().unwrap().is_none());

        let hashes = vec![
            rots_crypto_hash::hash512(b"epoch_blk_1"),
            rots_crypto_hash::hash512(b"epoch_blk_2"),
        ];
        let qcs = vec![rots_crypto_hash::hash512(b"epoch_qc_1")];
        db.save_epoch_entropy_snapshot(BlockHeight::new(5), &hashes, &qcs)
            .expect("save REE1");

        let (h, loaded_hashes, loaded_qcs) = db
            .load_epoch_entropy_snapshot()
            .expect("load REE1")
            .unwrap();
        assert_eq!(h, BlockHeight::new(5));
        assert_eq!(loaded_hashes, hashes);
        assert_eq!(loaded_qcs, qcs);

        // Alterar 1 byte -> debe fallar por checksum
        let path = dir.join("epoch_entropy_snapshot.bin");
        let mut raw = std::fs::read(&path).unwrap();
        raw[0] ^= 0xFF;
        std::fs::write(&path, &raw).unwrap();
        assert!(db.load_epoch_entropy_snapshot().is_err());

        // Limpiar -> Ok(None)
        db.clear_epoch_entropy_snapshot().expect("clear REE1");
        assert!(db.load_epoch_entropy_snapshot().unwrap().is_none());
        db.clear_epoch_entropy_snapshot().expect("clear idempotente");

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_aud17_a01_a02_atomic_checkpoint_manifest_and_cleanup() {
        let dir = std::env::temp_dir().join(format!(
            "rots_aud17_ckpt_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db = Database::open(&dir).expect("open db");
        assert!(db.load_commit_manifest().unwrap().is_none());

        // Commit checkpoint en altura 10
        let mut utxo = UtxoSet::new();
        utxo.insert(
            rots_tx::OutPoint::new(Hash512::from_bytes([0x01; 64]), 0),
            rots_utxo::UtxoEntry::new_regular(
                rots_tx::TxOutput::new(
                    rots_types::Amount::from_atomic(5_000),
                    Hash512::from_bytes([0x02; 64]),
                ),
                BlockHeight::new(10),
            ),
        );
        let mut roots = HashMap::new();
        roots.insert(
            (ShardId::BEACON, BlockHeight::new(10)),
            Hash512::from_bytes([0xAA; 64]),
        );
        let meta10 = ChainMetadata {
            genesis_hash: Hash512::from_bytes([0x99; 64]),
            highest_height: BlockHeight::new(10),
            highest_view: ViewNumber::new(10),
            highest_qc: QuorumCertificate::genesis(),
        };

        db.save_utxo_snapshot_staged(&utxo, 10).unwrap();
        db.save_anchored_receipts_roots_at_height(&roots, 10).unwrap();
        let m10 = db
            .commit_atomic_checkpoint(BlockHeight::new(10), Some(&meta10))
            .unwrap();
        assert_eq!(m10.height, BlockHeight::new(10));
        assert!(m10.has_anchored_roots);
        assert!(m10.has_metadata);
        assert_eq!(db.utxo_snapshot_height().unwrap(), 10);
        assert_eq!(db.load_metadata().unwrap(), Some(meta10));
        assert_eq!(db.load_anchored_receipts_roots().unwrap(), Some(roots));

        // Staging en altura 20 sin commit no afecta al manifiesto activo (altura 10)
        db.save_utxo_snapshot_staged(&utxo, 20).unwrap();
        assert_eq!(db.load_commit_manifest().unwrap().unwrap().height, BlockHeight::new(10));

        // Commit en altura 20 limpia h_00000000000000000010
        let m20 = db.commit_atomic_checkpoint(BlockHeight::new(20), None).unwrap();
        assert_eq!(m20.height, BlockHeight::new(20));
        assert!(!dir.join("checkpoints").join("h_00000000000000000010").exists());
        assert!(dir.join("checkpoints").join("h_00000000000000000020").exists());

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_aud17_closure_load_metadata_prefers_newer_legacy_wal_after_checkpoint() {
        let dir = std::env::temp_dir().join(format!(
            "rots_aud17_meta_wal_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db = Database::open(&dir).expect("open db");

        // 1. Checkpoint atómico en altura 10 con metadata(10).
        let mut utxo = UtxoSet::new();
        utxo.insert(
            rots_tx::OutPoint::new(Hash512::from_bytes([0x10; 64]), 0),
            rots_utxo::UtxoEntry::new_regular(
                rots_tx::TxOutput::new(
                    rots_types::Amount::from_atomic(1_000),
                    Hash512::from_bytes([0x11; 64]),
                ),
                BlockHeight::new(10),
            ),
        );
        let meta10 = ChainMetadata {
            genesis_hash: Hash512::from_bytes([0x99; 64]),
            highest_height: BlockHeight::new(10),
            highest_view: ViewNumber::new(10),
            highest_qc: QuorumCertificate::genesis(),
        };
        db.save_utxo_snapshot_staged(&utxo, 10).unwrap();
        db.commit_atomic_checkpoint(BlockHeight::new(10), Some(&meta10))
            .unwrap();
        assert_eq!(db.load_metadata().unwrap(), Some(meta10.clone()));

        // 2. Bloques WAL 11..=15 y save_metadata(15) en ruta legacy meta/chain.meta.
        let total_emission = BlockHeight::new(100_000);
        for h in 11u64..=15u64 {
            let height = BlockHeight::new(h);
            let subsidy = rots_types::Amount::from_atomic(1_000);
            let coinbase = rots_tx::CoinbaseBuilder::build(
                height,
                subsidy,
                Hash512::from_bytes([h as u8; 64]),
                &h.to_le_bytes(),
            )
            .unwrap();
            let tx_root = rots_crypto_hash::MerkleTree512::from_leaves(&[coinbase.tx_id()])
                .unwrap()
                .root();
            let header = BlockHeader {
                parent_hash: Hash512::ZERO,
                height,
                view: ViewNumber::new(h),
                tx_merkle_root: tx_root,
                state_root: Hash512::ZERO,
                timestamp: 1_700_000_000 + h,
                proposer: Hash512::from_bytes([0x22; 64]),
                justify_qc: QuorumCertificate::genesis(),
                proposer_signature: Vec::new(),
                outgoing_receipts_root: Hash512::ZERO,
            };
            let block = Block::new(header, vec![coinbase]).unwrap();
            db.append_utxo_wal(&block).unwrap();
        }
        let meta15 = ChainMetadata {
            genesis_hash: Hash512::from_bytes([0x99; 64]),
            highest_height: BlockHeight::new(15),
            highest_view: ViewNumber::new(15),
            highest_qc: QuorumCertificate::genesis(),
        };
        db.save_metadata(&meta15).unwrap();

        // 3. load_metadata() debe devolver altura 15 y no ocultar bloques 11..=15.
        let loaded_meta = db.load_metadata().unwrap().unwrap();
        assert_eq!(loaded_meta.highest_height, BlockHeight::new(15));
        let (recovered_utxo, snap_h) = db
            .load_utxo_state_with_wal_checked(total_emission, loaded_meta.highest_height)
            .unwrap();
        assert_eq!(snap_h, 10);
        assert_eq!(recovered_utxo.len(), 6); // 1 del checkpoint + 5 coinbases WAL (11..=15)

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_aud17_closure_partial_checkpoint_preserves_auxiliary_artifacts_and_clear_entropy() {
        let dir = std::env::temp_dir().join(format!(
            "rots_aud17_partial_ckpt_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db = Database::open(&dir).expect("open db");

        let mut utxo = UtxoSet::new();
        utxo.insert(
            rots_tx::OutPoint::new(Hash512::from_bytes([0x01; 64]), 0),
            rots_utxo::UtxoEntry::new_regular(
                rots_tx::TxOutput::new(
                    rots_types::Amount::from_atomic(5_000),
                    Hash512::from_bytes([0x02; 64]),
                ),
                BlockHeight::new(10),
            ),
        );
        let init_vs = ValidatorSet::new(vec![ValidatorInfo::from_public_key(
            vec![0x11; 32],
            100,
        )])
        .unwrap();
        let staking_pool = StakingPool::new(init_vs, rots_staking::EpochSchedule::new(10));
        let mut accounts = HashMap::new();
        accounts.insert(
            Hash512::from_bytes([0x05; 64]),
            AccountEntry {
                balance: rots_types::Amount::from_atomic(777),
                sequence_nonce: 3,
                last_updated_height: BlockHeight::new(10),
            },
        );
        let mut roots = HashMap::new();
        roots.insert(
            (ShardId::BEACON, BlockHeight::new(10)),
            Hash512::from_bytes([0xAB; 64]),
        );
        let ent_hashes = vec![Hash512::from_bytes([0xCD; 64])];
        let ent_qcs = vec![Hash512::from_bytes([0xEF; 64])];
        let meta10 = ChainMetadata {
            genesis_hash: Hash512::from_bytes([0x99; 64]),
            highest_height: BlockHeight::new(10),
            highest_view: ViewNumber::new(10),
            highest_qc: QuorumCertificate::genesis(),
        };

        db.save_utxo_snapshot_staged(&utxo, 10).unwrap();
        db.save_staking_pool_at_height(&staking_pool, 10).unwrap();
        db.save_account_snapshot_at_height(&accounts, 10).unwrap();
        db.save_anchored_receipts_roots_at_height(&roots, 10).unwrap();
        db.save_epoch_entropy_snapshot_at_height(BlockHeight::new(10), &ent_hashes, &ent_qcs)
            .unwrap();
        let m10 = db
            .commit_atomic_checkpoint(BlockHeight::new(10), Some(&meta10))
            .unwrap();
        assert!(m10.has_staking);
        assert!(m10.has_accounts);
        assert!(m10.has_anchored_roots);
        assert!(m10.has_epoch_entropy);

        // Checkpoint parcial en altura 11 (solo utxo + metadata).
        let meta11 = ChainMetadata {
            genesis_hash: Hash512::from_bytes([0x99; 64]),
            highest_height: BlockHeight::new(11),
            highest_view: ViewNumber::new(11),
            highest_qc: QuorumCertificate::genesis(),
        };
        db.save_utxo_snapshot_staged(&utxo, 11).unwrap();
        let m11 = db
            .commit_atomic_checkpoint(BlockHeight::new(11), Some(&meta11))
            .unwrap();
        assert!(m11.has_staking);
        assert!(m11.has_accounts);
        assert!(m11.has_anchored_roots);
        assert!(m11.has_epoch_entropy);
        assert!(!dir.join("checkpoints").join("h_00000000000000000010").exists());

        // Todos los artefactos auxiliares siguen cargando tras borrar h_10.
        assert!(db.load_staking_pool().unwrap().is_some());
        assert_eq!(db.load_account_snapshot().unwrap(), accounts);
        assert_eq!(db.load_anchored_receipts_roots().unwrap(), Some(roots));
        assert_eq!(
            db.load_epoch_entropy_snapshot().unwrap(),
            Some((BlockHeight::new(10), ent_hashes, ent_qcs))
        );

        // clear_epoch_entropy_snapshot() debe limpiar tanto legacy como el checkpoint activo.
        db.clear_epoch_entropy_snapshot().unwrap();
        assert!(db.load_epoch_entropy_snapshot().unwrap().is_none());
        assert!(!db.load_commit_manifest().unwrap().unwrap().has_epoch_entropy);

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_aud18_a03_atomic_checkpoint_shcs2_shcm1_and_no_inplace_overwrite() {
        let dir = std::env::temp_dir().join(format!(
            "rots_aud18_a03_ckpt_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db = Database::open(&dir).expect("open db");

        // 1. Verificar decodificación retrocompatible de CMN1.
        let mut cmn1 = [0u8; CommitManifest::V1_SERIALIZED_LEN];
        cmn1[0..4].copy_from_slice(b"CMN1");
        cmn1[4..12].copy_from_slice(&42u64.to_le_bytes());
        cmn1[12..20].copy_from_slice(&42u64.to_le_bytes());
        cmn1[20] = 0b0001_0001; // has_staking + has_metadata
        let decoded_v1 = CommitManifest::from_bytes(&cmn1).expect("decode CMN1");
        assert_eq!(decoded_v1.height, BlockHeight::new(42));
        assert_eq!(decoded_v1.utxo_height, 42);
        assert_eq!(decoded_v1.generation, 0);
        assert!(decoded_v1.has_staking);
        assert!(decoded_v1.has_metadata);
        assert!(!decoded_v1.has_shard_control);
        assert!(!decoded_v1.has_shard_committees);

        // 2. Staging + commit atómico en altura 10 (gen 0) con SHCS2 y SHCM1 + UTXO.
        let mut utxo = UtxoSet::new();
        utxo.insert(
            rots_tx::OutPoint::new(Hash512::from_bytes([0x10; 64]), 0),
            rots_utxo::UtxoEntry::new_regular(
                rots_tx::TxOutput::new(
                    rots_types::Amount::from_atomic(10_000),
                    Hash512::from_bytes([0x11; 64]),
                ),
                BlockHeight::new(10),
            ),
        );
        let mut shcs_v0 = rots_consensus_types::ShardControlState::new(4);
        shcs_v0.ema_occupancy_bps = 1_234;
        shcs_v0.last_epoch_seed = Hash512::from_bytes([0xAA; 64]);

        let vs0_a = ValidatorSet::new(vec![ValidatorInfo::from_public_key(vec![0x11; 32], 100)])
            .unwrap();
        let mut committees_v0 = BTreeMap::new();
        committees_v0.insert(ShardId::new(0), vs0_a);

        db.save_utxo_snapshot_staged(&utxo, 10).unwrap();
        db.save_shard_control_state_at_height(&shcs_v0, 10).unwrap();
        db.save_shard_committees_at_height(&committees_v0, 10).unwrap();
        let m0 = db.commit_atomic_checkpoint(BlockHeight::new(10), None).unwrap();
        assert_eq!(m0.generation, 0);
        assert!(m0.has_shard_control);
        assert!(m0.has_shard_committees);
        assert_eq!(db.load_shard_control_state().unwrap(), Some(shcs_v0.clone()));
        assert_eq!(db.load_shard_committees().unwrap(), Some(committees_v0.clone()));
        let dir_g0 = dir.join("checkpoints").join("h_00000000000000000010");
        let dir_g1 = dir.join("checkpoints").join("h_00000000000000000010_g0001");
        assert!(dir_g0.exists());
        assert!(!dir_g1.exists());

        // 3. Re-staging a la MISMA altura 10 debe escribir en generación 1 sin sobrescribir gen 0.
        let mut shcs_v1 = shcs_v0.clone();
        shcs_v1.ema_occupancy_bps = 5_678;
        shcs_v1.last_epoch_seed = Hash512::from_bytes([0xBB; 64]);
        let vs1_a = ValidatorSet::new(vec![ValidatorInfo::from_public_key(vec![0x22; 32], 250)])
            .unwrap();
        let mut committees_v1 = BTreeMap::new();
        committees_v1.insert(ShardId::new(0), vs1_a);

        db.save_utxo_snapshot_staged(&utxo, 10).unwrap();
        db.save_shard_control_state_at_height(&shcs_v1, 10).unwrap();
        db.save_shard_committees_at_height(&committees_v1, 10).unwrap();

        assert!(dir_g0.exists());
        assert!(dir_g1.exists());
        // Antes de escribir commit_manifest.bin, el estado visible sigue siendo gen 0 intacto.
        assert_eq!(db.load_commit_manifest().unwrap().unwrap().generation, 0);
        assert_eq!(db.load_shard_control_state().unwrap(), Some(shcs_v0));
        assert_eq!(db.load_shard_committees().unwrap(), Some(committees_v0));

        // 4. Commit en altura 10 avanza a gen 1 y limpia gen 0.
        let m1 = db.commit_atomic_checkpoint(BlockHeight::new(10), None).unwrap();
        assert_eq!(m1.generation, 1);
        assert!(m1.has_shard_control);
        assert!(m1.has_shard_committees);
        assert!(!dir_g0.exists());
        assert!(dir_g1.exists());
        assert_eq!(db.load_shard_control_state().unwrap(), Some(shcs_v1.clone()));
        assert_eq!(db.load_shard_committees().unwrap(), Some(committees_v1.clone()));

        // 5. Actualizaciones directas posteriores al commit (ej. rotación de época / slashing)
        // deben verse de inmediato en load_* y preservarse en el siguiente commit atómico.
        let mut shcs_v2 = shcs_v1;
        shcs_v2.ema_occupancy_bps = 9_001;
        shcs_v2.last_epoch_seed = Hash512::from_bytes([0xCC; 64]);
        let vs2_a = ValidatorSet::new(vec![ValidatorInfo::from_public_key(vec![0x33; 32], 500)])
            .unwrap();
        let mut committees_v2 = BTreeMap::new();
        committees_v2.insert(ShardId::new(0), vs2_a);

        db.save_shard_control_state(&shcs_v2).unwrap();
        db.save_shard_committees(&committees_v2).unwrap();
        assert_eq!(db.load_shard_control_state().unwrap(), Some(shcs_v2.clone()));
        assert_eq!(db.load_shard_committees().unwrap(), Some(committees_v2.clone()));

        db.save_utxo_snapshot_staged(&utxo, 11).unwrap();
        let m2 = db.commit_atomic_checkpoint(BlockHeight::new(11), None).unwrap();
        assert!(m2.has_shard_control);
        assert!(m2.has_shard_committees);
        assert_eq!(db.load_shard_control_state().unwrap(), Some(shcs_v2));
        assert_eq!(db.load_shard_committees().unwrap(), Some(committees_v2));

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
