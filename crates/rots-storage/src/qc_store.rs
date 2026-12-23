//! Almacén de Certificados de Quórum (QC) en disco.

use std::path::{Path, PathBuf};
use rots_consensus_types::{QuorumCertificate, ViewNumber};
use rots_crypto_hash::Hash512;

use crate::atomic_file::AtomicFile;
use crate::codec::StorageCodec;
use crate::error::StorageError;

/// Gestor de persistencia de Certificados de Quórum BFT (prefijado por `shard_id: u16`).
pub struct QcStore {
    base_dir: PathBuf,
    shard_id: u16,
}

impl QcStore {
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

    fn qc_path(&self, view: ViewNumber) -> PathBuf {
        let root = if self.shard_id == 0 {
            self.base_dir.clone()
        } else {
            self.base_dir.join(format!("shard_{:04}", self.shard_id))
        };
        root.join("qcs").join(format!("{:012}.qc", view.as_u64()))
    }

    /// Almacena un certificado QC atómicamente.
    pub fn put_qc(&self, qc: &QuorumCertificate) -> Result<(), StorageError> {
        let encoded = StorageCodec::encode_qc(qc);
        AtomicFile::write_with_checksum(self.qc_path(qc.view), &encoded)
    }

    /// Lee un certificado QC por su vista.
    pub fn get_qc_by_view(&self, view: ViewNumber) -> Result<QuorumCertificate, StorageError> {
        let path = self.qc_path(view);
        if !path.exists() {
            return Err(StorageError::QcNotFound(Hash512::ZERO));
        }

        let raw = AtomicFile::read_with_checksum(path)?;
        StorageCodec::decode_qc(&raw)
    }
}
