//! Almacén en disco de bloques por hash y altura.

use std::path::{Path, PathBuf};
use rots_consensus_types::Block;
use rots_crypto_hash::Hash512;
use rots_types::BlockHeight;

use crate::atomic_file::AtomicFile;
use crate::codec::StorageCodec;
use crate::error::StorageError;

/// Gestor de persistencia de bloques históricos.
pub struct BlockStore {
    base_dir: PathBuf,
}

impl BlockStore {
    /// Inicializa el almacén de bloques en el directorio especificado.
    pub fn new<P: AsRef<Path>>(base_dir: P) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
        }
    }

    fn block_path(&self, hash: &Hash512) -> PathBuf {
        self.base_dir.join("blocks").join(format!("{}.dat", hash.to_hex()))
    }

    fn height_index_path(&self, height: BlockHeight) -> PathBuf {
        self.base_dir
            .join("heights")
            .join(format!("{:012}.idx", height.as_u64()))
    }

    /// Almacena un bloque completo con integridad BLAKE3-512 y actualiza su índice por altura.
    pub fn put_block(&self, block: &Block) -> Result<(), StorageError> {
        let block_hash = block.block_hash();
        let height = block.header.height;

        let encoded = StorageCodec::encode_block(block);
        AtomicFile::write_with_checksum(self.block_path(&block_hash), &encoded)?;

        // Índice por altura
        let hash_hex = block_hash.to_hex();
        AtomicFile::write_atomic(self.height_index_path(height), hash_hex.as_bytes())?;

        Ok(())
    }

    /// Lee un bloque por su Hash512.
    pub fn get_block_by_hash(&self, hash: &Hash512) -> Result<Block, StorageError> {
        let path = self.block_path(hash);
        if !path.exists() {
            return Err(StorageError::BlockNotFound(*hash));
        }

        let raw = AtomicFile::read_with_checksum(path)?;
        StorageCodec::decode_block(&raw)
    }

    /// Lee un bloque por su altura BlockHeight consultando primero el índice.
    pub fn get_block_by_height(&self, height: BlockHeight) -> Result<Block, StorageError> {
        let idx_path = self.height_index_path(height);
        if !idx_path.exists() {
            return Err(StorageError::BlockNotFound(Hash512::ZERO));
        }

        let hash_hex_bytes = std::fs::read(idx_path)?;
        let hash_hex = String::from_utf8(hash_hex_bytes)
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;

        let block_hash: Hash512 = hash_hex
            .parse()
            .map_err(|_| StorageError::SerializationError("Hash inválido en índice".into()))?;

        self.get_block_by_hash(&block_hash)
    }
}
