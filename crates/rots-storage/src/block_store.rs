//! Almacén en disco de bloques por hash y altura.

use std::path::{Path, PathBuf};
use rots_consensus_types::{Block, BlockHeader};
use rots_crypto_hash::Hash512;
use rots_types::BlockHeight;

use crate::atomic_file::AtomicFile;
use crate::codec::StorageCodec;
use crate::error::StorageError;
use crate::pruner::PruneReport;

/// Gestor de persistencia de bloques históricos y poda rodante.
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
        let hex = hash.to_hex();
        self.base_dir
            .join("blocks")
            .join(&hex[0..2])
            .join(&hex[2..4])
            .join(format!("{}.dat", hex))
    }

    fn legacy_block_path(&self, hash: &Hash512) -> PathBuf {
        self.base_dir.join("blocks").join(format!("{}.dat", hash.to_hex()))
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
        self.base_dir
            .join("heights")
            .join(format!("{:09}", bucket))
            .join(format!("{:012}.idx", height.as_u64()))
    }

    fn legacy_height_index_path(&self, height: BlockHeight) -> PathBuf {
        self.base_dir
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
        self.base_dir
            .join("headers")
            .join(format!("{:09}", bucket))
            .join(format!("{:012}.hdr", height.as_u64()))
    }

    fn legacy_header_path(&self, height: BlockHeight) -> PathBuf {
        self.base_dir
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
        self.base_dir.join("meta").join("last_pruned.meta")
    }

    /// Almacena un bloque completo con integridad BLAKE3-512 y actualiza su índice por altura.
    pub fn put_block(&self, block: &Block) -> Result<(), StorageError> {
        let block_hash = block.block_hash();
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
        let block_hash = block.block_hash();
        let encoded = StorageCodec::encode_block(block);
        AtomicFile::write_with_checksum(self.block_path(&block_hash), &encoded)?;
        Ok(())
    }

    fn read_height_index_hash(&self, idx_path: &Path) -> Result<Hash512, StorageError> {
        let hash_hex_bytes = match AtomicFile::read_with_checksum(idx_path) {
            Ok(b) => b,
            Err(_) => std::fs::read(idx_path)?,
        };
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
            let (header, _) = StorageCodec::decode_header(&raw)?;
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
        let bytes = match AtomicFile::read_with_checksum(&path) {
            Ok(b) => b,
            Err(_) => std::fs::read(&path)?,
        };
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
            .map(|h| h.as_u64() + 1)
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
