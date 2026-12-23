//! Almacén de metadatos globales de la cadena (Chain Metadata).

use std::path::{Path, PathBuf};
use rots_consensus_types::{QuorumCertificate, ViewNumber};
use rots_crypto_hash::Hash512;
use rots_types::BlockHeight;

use crate::atomic_file::AtomicFile;
use crate::codec::StorageCodec;
use crate::error::StorageError;

/// Metadatos consolidados del estado de la cadena.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainMetadata {
    pub genesis_hash: Hash512,
    pub highest_height: BlockHeight,
    pub highest_view: ViewNumber,
    pub highest_qc: QuorumCertificate,
}

/// Gestor de persistencia de metadatos de la cadena.
pub struct MetaStore {
    base_dir: PathBuf,
}

impl MetaStore {
    pub fn new<P: AsRef<Path>>(base_dir: P) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
        }
    }

    fn meta_path(&self) -> PathBuf {
        self.base_dir.join("meta").join("chain.meta")
    }

    /// Serializa `ChainMetadata` a bytes canónicos.
    pub fn encode_metadata_bytes(meta: &ChainMetadata) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(meta.genesis_hash.as_bytes());
        buf.extend_from_slice(&meta.highest_height.as_u64().to_le_bytes());
        buf.extend_from_slice(&meta.highest_view.as_u64().to_le_bytes());

        let qc_bytes = StorageCodec::encode_qc(&meta.highest_qc);
        buf.extend_from_slice(&(qc_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&qc_bytes);
        buf
    }

    /// Deserializa `ChainMetadata` desde bytes canónicos.
    pub fn decode_metadata_bytes(raw: &[u8]) -> Result<ChainMetadata, StorageError> {
        if raw.len() < 64 + 8 + 8 + 4 {
            return Err(StorageError::SerializationError(
                "Archivo chain.meta corrupto o truncado".into(),
            ));
        }

        let mut offset = 0;
        let genesis_hash = crate::codec::read_hash512(raw, &mut offset)?;
        let highest_height = BlockHeight::new(crate::codec::read_u64_le(raw, &mut offset)?);
        let highest_view = ViewNumber::new(crate::codec::read_u64_le(raw, &mut offset)?);
        let qc_len = crate::codec::read_u32_le(raw, &mut offset)? as usize;

        let qc_end = offset
            .checked_add(qc_len)
            .ok_or_else(|| StorageError::SerializationError("Desbordamiento en longitud de QC en metadatos".into()))?;
        if raw.len() != qc_end {
            return Err(StorageError::SerializationError(
                "QC en metadatos truncado o con bytes residuales".into(),
            ));
        }

        let highest_qc = StorageCodec::decode_qc(&raw[offset..qc_end])?;

        Ok(ChainMetadata {
            genesis_hash,
            highest_height,
            highest_view,
            highest_qc,
        })
    }

    /// Guarda los metadatos de la cadena con verificación BLAKE3-512.
    pub fn save_metadata(&self, meta: &ChainMetadata) -> Result<(), StorageError> {
        let buf = Self::encode_metadata_bytes(meta);
        AtomicFile::write_with_checksum(self.meta_path(), &buf)
    }

    /// Carga los metadatos de la cadena.
    pub fn load_metadata(&self) -> Result<Option<ChainMetadata>, StorageError> {
        let path = self.meta_path();
        if !path.exists() {
            return Ok(None);
        }

        let raw = AtomicFile::read_with_checksum(path)?;
        Self::decode_metadata_bytes(&raw).map(Some)
    }
}
