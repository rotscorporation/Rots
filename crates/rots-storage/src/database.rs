//! Fachada unificada de base de datos en disco (Database).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber};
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

/// Base de datos de persistencia atómica en disco para el nodo ROTS con bloqueo exclusivo por directorio.
pub struct Database {
    base_dir: PathBuf,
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
    /// Abre o crea una base de datos en el directorio especificado adquiriendo un lock de archivo.
    pub fn open<P: AsRef<Path>>(data_dir: P) -> Result<Self, StorageError> {
        let base_dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&base_dir)?;

        let lock_path = base_dir.join(".rots.lock");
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

        let block_store = BlockStore::new(&base_dir);
        let qc_store = QcStore::new(&base_dir);
        let utxo_store = UtxoStore::new(&base_dir);
        let account_store = AccountStore::new(&base_dir);
        let meta_store = MetaStore::new(&base_dir);
        let safety_store = SafetyStore::new(&base_dir);
        let staking_store = StakingStore::new(&base_dir);

        Ok(Self {
            base_dir,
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

    /// Retorna la ruta al directorio raíz de la base de datos.
    #[inline]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// Guarda un bloque en disco.
    #[inline]
    pub fn put_block(&self, block: &Block) -> Result<(), StorageError> {
        self.block_store.put_block(block)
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

    /// Guarda una instantánea del conjunto UTXO.
    #[inline]
    pub fn save_utxo_snapshot(&self, utxo_set: &UtxoSet) -> Result<(), StorageError> {
        self.utxo_store.save_snapshot(utxo_set)
    }

    /// Guarda una instantánea podada (pruned) del conjunto UTXO en disco omitiendo RangeProofs.
    #[inline]
    pub fn save_utxo_snapshot_pruned(&self, utxo_set: &UtxoSet) -> Result<(), StorageError> {
        self.utxo_store.save_snapshot_pruned(utxo_set)
    }

    /// Añade el delta de un bloque finalizado al WAL incremental (`utxo.wal`) en O(bloque).
    #[inline]
    pub fn append_utxo_wal(&self, block: &Block) -> Result<(), StorageError> {
        self.utxo_store.append_block_wal(block)
    }

    /// Carga la instantánea del conjunto UTXO.
    #[inline]
    pub fn load_utxo_snapshot(&self) -> Result<UtxoSet, StorageError> {
        self.utxo_store.load_snapshot()
    }

    /// Carga la instantánea base UTXO y reaplica cualquier bloque pendiente del WAL incremental (`utxo.wal`).
    #[inline]
    pub fn load_utxo_state_with_wal(&self, total_emission_blocks: BlockHeight) -> Result<UtxoSet, StorageError> {
        let (mut set, snapshot_height) = self.utxo_store.load_snapshot_with_height()?;
        let _ = self
            .utxo_store
            .replay_wal_into_since(&mut set, total_emission_blocks, snapshot_height)?;
        Ok(set)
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

    /// Carga los metadatos de la cadena.
    #[inline]
    pub fn load_metadata(&self) -> Result<Option<ChainMetadata>, StorageError> {
        self.meta_store.load_metadata()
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

    /// Carga la instantánea del estado de cuentas consolidadas desde disco.
    #[inline]
    pub fn load_account_snapshot(&self) -> Result<HashMap<Hash512, AccountEntry>, StorageError> {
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

    /// Carga el estado persistido del pool de staking desde disco (si existe).
    #[inline]
    pub fn load_staking_pool(&self) -> Result<Option<StakingPool>, StorageError> {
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
            let _ = std::fs::remove_file(wal);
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
            let _ = std::fs::remove_file(wal);
        }
        Ok(())
    }
}
