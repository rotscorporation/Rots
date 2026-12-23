//! Almacén en disco de bloques por hash y altura.

use std::path::{Path, PathBuf};
use rots_consensus_types::{Block, BlockHeader, ShardId};
use rots_crypto_hash::Hash512;
use rots_types::BlockHeight;

use crate::atomic_file::AtomicFile;
use crate::codec::StorageCodec;
use crate::error::StorageError;
use crate::pruner::PruneReport;

/// Gestor de persistencia de bloques históricos y poda rodante (prefijado por `shard_id: u16`).
pub struct BlockStore {
    base_dir: PathBuf,
    shard_id: u16,
}

impl BlockStore {
    /// Inicializa el almacén de bloques en el directorio especificado para Shard 0 (retrocompatible).
    pub fn new<P: AsRef<Path>>(base_dir: P) -> Self {
        Self::new_for_shard(base_dir, 0)
    }

    /// Inicializa el almacén de bloques prefijado por `shard_id: u16` (`0` = prefijo por defecto).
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

    fn block_path(&self, hash: &Hash512) -> PathBuf {
        let hex = hash.to_hex();
        self.shard_root()
            .join("blocks")
            .join(&hex[0..2])
            .join(&hex[2..4])
            .join(format!("{}.dat", hex))
    }

    fn legacy_block_path(&self, hash: &Hash512) -> PathBuf {
        self.shard_root().join("blocks").join(format!("{}.dat", hash.to_hex()))
    }

    fn resolve_block_path(&self, hash: &Hash512) -> Option<PathBuf> {
        let sharded = self.block_path(hash);
        if sharded.exists() {
            return Some(sharded);
        }
        let legacy = self.legacy_block_path(hash);
        if legacy.exists() {
            return Some(legacy);
        }
        None
    }

    fn height_index_path(&self, height: BlockHeight) -> PathBuf {
        let bucket = height.as_u64() / 1_000;
        self.shard_root()
            .join("heights")
            .join(format!("{:09}", bucket))
            .join(format!("{:012}.idx", height.as_u64()))
    }

    fn legacy_height_index_path(&self, height: BlockHeight) -> PathBuf {
        self.shard_root()
            .join("heights")
            .join(format!("{:012}.idx", height.as_u64()))
    }

    fn resolve_height_index_path(&self, height: BlockHeight) -> Option<PathBuf> {
        let sharded = self.height_index_path(height);
        if sharded.exists() {
            return Some(sharded);
        }
        let legacy = self.legacy_height_index_path(height);
        if legacy.exists() {
            return Some(legacy);
        }
        None
    }

    fn header_path(&self, height: BlockHeight) -> PathBuf {
        let bucket = height.as_u64() / 1_000;
        self.shard_root()
            .join("headers")
            .join(format!("{:09}", bucket))
            .join(format!("{:012}.hdr", height.as_u64()))
    }

    fn legacy_header_path(&self, height: BlockHeight) -> PathBuf {
        self.shard_root()
            .join("headers")
            .join(format!("{:012}.hdr", height.as_u64()))
    }

    fn resolve_header_path(&self, height: BlockHeight) -> Option<PathBuf> {
        let sharded = self.header_path(height);
        if sharded.exists() {
            return Some(sharded);
        }
        let legacy = self.legacy_header_path(height);
        if legacy.exists() {
            return Some(legacy);
        }
        None
    }

    fn prune_meta_path(&self) -> PathBuf {
        self.shard_root().join("meta").join("last_pruned.meta")
    }

    /// Almacena un bloque completo con integridad BLAKE3-512 y actualiza su índice por altura.
    pub fn put_block(&self, block: &Block) -> Result<(), StorageError> {
        let block_hash = block.header.block_hash_for_shard(ShardId::new(self.shard_id));
        let height = block.header.height;

        let encoded = StorageCodec::encode_block(block);
        AtomicFile::write_with_checksum(self.block_path(&block_hash), &encoded)?;

        // Índice por altura con checksum BLAKE3-512
        let hash_hex = block_hash.to_hex();
        AtomicFile::write_with_checksum(self.height_index_path(height), hash_hex.as_bytes())?;

        // Guardar también la cabecera permanentemente para que perdure tras la poda
        let header_encoded = StorageCodec::encode_header(&block.header);
        AtomicFile::write_with_checksum(self.header_path(height), &header_encoded)?;

        Ok(())
    }

    /// Almacena un bloque certificado pero aún no comprometido únicamente por su Hash512
    /// (sin modificar el índice canónico de alturas comprometidas ni cabeceras finalizadas).
    pub fn put_block_by_hash_only(&self, block: &Block) -> Result<(), StorageError> {
        let block_hash = block.header.block_hash_for_shard(ShardId::new(self.shard_id));
        let encoded = StorageCodec::encode_block(block);
        AtomicFile::write_with_checksum(self.block_path(&block_hash), &encoded)?;
        Ok(())
    }

    /// Persiste únicamente la cabecera (`BlockHeader`) indexada por altura con checksum (A-13 State Sync).
    pub fn put_block_header(&self, header: &BlockHeader) -> Result<(), StorageError> {
        let encoded = StorageCodec::encode_header(header);
        AtomicFile::write_with_checksum(self.header_path(header.height), &encoded)?;
        let hash_hex = header.block_hash_for_shard(ShardId::new(self.shard_id)).to_hex();
        AtomicFile::write_with_checksum(self.height_index_path(header.height), hash_hex.as_bytes())?;
        Ok(())
    }

    fn read_height_index_hash(&self, idx_path: &Path) -> Result<Hash512, StorageError> {
        // AUD5-B06: Exigir siempre integridad verificada con checksum BLAKE3-512 (sin rama legacy muerta).
        let hash_hex_bytes = AtomicFile::read_with_checksum(idx_path)?;
        let hash_hex = String::from_utf8(hash_hex_bytes)
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;
        hash_hex
            .parse()
            .map_err(|_| StorageError::SerializationError("Hash inválido en índice".into()))
    }

    /// Lee un bloque por su Hash512.
    pub fn get_block_by_hash(&self, hash: &Hash512) -> Result<Block, StorageError> {
        let path = self
            .resolve_block_path(hash)
            .ok_or(StorageError::BlockNotFound(*hash))?;

        let raw = AtomicFile::read_with_checksum(path)?;
        StorageCodec::decode_block(&raw)
    }

    /// Lee un bloque por su altura BlockHeight consultando primero el índice.
    ///
    /// Si el cuerpo de transacciones del bloque fue podado por la ventana de retención,
    /// pero su cabecera sigue existiendo, retorna `Err(StorageError::BlockPruned(height))`.
    pub fn get_block_by_height(&self, height: BlockHeight) -> Result<Block, StorageError> {
        let idx_path = self
            .resolve_height_index_path(height)
            .ok_or(StorageError::BlockNotFound(Hash512::ZERO))?;

        let block_hash = self.read_height_index_hash(&idx_path)?;

        if self.resolve_block_path(&block_hash).is_none() {
            if self.resolve_header_path(height).is_some() {
                return Err(StorageError::BlockPruned(height));
            }
            return Err(StorageError::BlockNotFound(block_hash));
        }

        self.get_block_by_hash(&block_hash)
    }

    /// Lee la cabecera de un bloque por su altura (disponible permanentemente, incluso tras podar el bloque).
    pub fn get_block_header_by_height(&self, height: BlockHeight) -> Result<BlockHeader, StorageError> {
        if let Some(hdr_path) = self.resolve_header_path(height) {
            let raw = AtomicFile::read_with_checksum(hdr_path)?;
            let (header, consumed) = StorageCodec::decode_header(&raw)?;
            if consumed != raw.len() {
                return Err(StorageError::SerializationError(
                    "Bytes excedentes inesperados al final de la cabecera de bloque".into(),
                ));
            }
            return Ok(header);
        }

        // Si no está el archivo individual de cabecera, intentar leer del bloque completo
        let block = self.get_block_by_height(height)?;
        Ok(block.header)
    }

    /// Comprueba si el cuerpo de un bloque en cierta altura ha sido podado.
    pub fn is_block_pruned(&self, height: BlockHeight) -> bool {
        let Some(idx_path) = self.resolve_height_index_path(height) else {
            return false;
        };

        if let Ok(block_hash) = self.read_height_index_hash(&idx_path) {
            return self.resolve_block_path(&block_hash).is_none()
                && self.resolve_header_path(height).is_some();
        }
        false
    }

    /// Obtiene la altura del último bloque podado (con verificación de checksum).
    pub fn get_last_pruned_height(&self) -> Result<Option<BlockHeight>, StorageError> {
        let path = self.prune_meta_path();
        if !path.exists() {
            return Ok(None);
        }
        // AUD6-M04: Exigir siempre checksum BLAKE3-512 válido sin fallback sin integridad
        let bytes = AtomicFile::read_with_checksum(&path)?;
        if bytes.len() != 8 {
            return Err(StorageError::SerializationError(
                "Archivo last_pruned.meta corrupto o truncado".into(),
            ));
        }
        let h = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        Ok(Some(BlockHeight::new(h)))
    }

    /// Guarda la altura del último bloque podado con checksum BLAKE3-512.
    pub fn set_last_pruned_height(&self, height: BlockHeight) -> Result<(), StorageError> {
        let bytes = height.as_u64().to_le_bytes();
        AtomicFile::write_with_checksum(self.prune_meta_path(), &bytes)
    }

    /// Poda los bloques con altura estrictamente menor a `threshold_height`.
    pub fn prune_blocks_before(&self, threshold_height: BlockHeight) -> Result<PruneReport, StorageError> {
        let start_height = self
            .get_last_pruned_height()?
            .map(|h| h.as_u64().saturating_add(1))
            .unwrap_or(0);

        let target_height = threshold_height.as_u64();
        if start_height >= target_height {
            return Ok(PruneReport {
                pruned_count: 0,
                pruned_before_height: threshold_height,
                oldest_retained_height: threshold_height,
            });
        }

        let mut pruned_count = 0u64;
        let mut last_contiguous_ok: Option<u64> = None;
        let mut any_failed = false;

        for h in start_height..target_height {
            let height = BlockHeight::new(h);
            let Some(idx_path) = self.resolve_height_index_path(height) else {
                if !any_failed {
                    last_contiguous_ok = Some(h);
                }
                continue;
            };

            if let Ok(block_hash) = self.read_height_index_hash(&idx_path) {
                if let Some(block_path) = self.resolve_block_path(&block_hash) {
                    let hdr_path = self.header_path(height);
                    if self.resolve_header_path(height).is_none() {
                        if let Ok(block) = self.get_block_by_hash(&block_hash) {
                            let header_encoded = StorageCodec::encode_header(&block.header);
                            let _ = AtomicFile::write_with_checksum(&hdr_path, &header_encoded);
                        }
                    }

                    if self.resolve_header_path(height).is_some()
                        && std::fs::remove_file(block_path).is_ok()
                    {
                        pruned_count += 1;
                        if !any_failed {
                            last_contiguous_ok = Some(h);
                        }
                    } else {
                        any_failed = true;
                    }
                } else if !any_failed {
                    last_contiguous_ok = Some(h);
                }
            } else {
                any_failed = true;
            }
        }

        if let Some(last_ok) = last_contiguous_ok {
            self.set_last_pruned_height(BlockHeight::new(last_ok))?;
        }

        Ok(PruneReport {
            pruned_count,
            pruned_before_height: threshold_height,
            oldest_retained_height: threshold_height,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aud6_m04_last_pruned_meta_requires_checksum_and_no_overflow() {
        let dir = std::env::temp_dir().join(format!(
            "rots_prune_meta_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = BlockStore::new(&dir);

        // Escribir 8 bytes crudos sin checksum BLAKE3-512 -> debe rechazarse
        let meta_path = store.prune_meta_path();
        if let Some(parent) = meta_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&meta_path, &42u64.to_le_bytes()).unwrap();
        assert!(store.get_last_pruned_height().is_err());

        // Guardar con checksum válido u64::MAX -> prune_blocks_before no debe hacer overflow
        store.set_last_pruned_height(BlockHeight::new(u64::MAX)).unwrap();
        assert_eq!(store.get_last_pruned_height().unwrap(), Some(BlockHeight::new(u64::MAX)));
        let report = store.prune_blocks_before(BlockHeight::new(100)).unwrap();
        assert_eq!(report.pruned_count, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
