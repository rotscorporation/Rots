//! Fachada unificada de base de datos en disco (Database).

use std::path::{Path, PathBuf};
use rots_consensus_types::{Block, QuorumCertificate, ViewNumber};
use rots_crypto_hash::Hash512;
use rots_types::BlockHeight;
use rots_utxo::UtxoSet;

use crate::block_store::BlockStore;
use crate::error::StorageError;
use crate::meta_store::{ChainMetadata, MetaStore};
use crate::qc_store::QcStore;
use crate::safety_store::{SafetyState, SafetyStore};
use crate::utxo_store::UtxoStore;

/// Base de datos de persistencia atómica en disco para el nodo ROTS.
pub struct Database {
    base_dir: PathBuf,
    block_store: BlockStore,
    qc_store: QcStore,
    utxo_store: UtxoStore,
    meta_store: MetaStore,
    safety_store: SafetyStore,
}

impl Database {
    /// Abre o crea una base de datos en el directorio especificado.
    pub fn open<P: AsRef<Path>>(data_dir: P) -> Result<Self, StorageError> {
        let base_dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&base_dir)?;

        let block_store = BlockStore::new(&base_dir);
        let qc_store = QcStore::new(&base_dir);
        let utxo_store = UtxoStore::new(&base_dir);
        let meta_store = MetaStore::new(&base_dir);
        let safety_store = SafetyStore::new(&base_dir);

        Ok(Self {
            base_dir,
            block_store,
            qc_store,
            utxo_store,
            meta_store,
            safety_store,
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

    /// Carga la instantánea del conjunto UTXO.
    #[inline]
    pub fn load_utxo_snapshot(&self) -> Result<UtxoSet, StorageError> {
        self.utxo_store.load_snapshot()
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
}
