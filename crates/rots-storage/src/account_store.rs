//! Almacén y persistencia de instantáneas (snapshots) del estado consolidado de cuentas.
//!
//! Implementa la persistencia en disco del modelo de cuentas (Opción 2), donde cada
//! billetera tiene una única fila compacta de 32 bytes (balance, nonce, altura),
//! permitiendo escalar a 1.000 millones de cuentas en ~68 GB comprimidos.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use rots_crypto_hash::{hash512_with_domain, Hash512};

use crate::atomic_file::AtomicFile;
use crate::error::StorageError;

pub use rots_utxo::{AccountEntry, DOMAIN_ACCOUNT_STATE_ROOT};

/// Número mágico identificador de instantánea de Cuentas v1 ("ACC1").
pub const ACCOUNT_SNAPSHOT_MAGIC_V1: u32 = 0x41434331;

/// Gestor de persistencia del estado de cuentas en disco.
pub struct AccountStore {
    base_dir: PathBuf,
}

impl AccountStore {
    /// Inicializa el almacén de cuentas en el directorio especificado.
    pub fn new<P: AsRef<Path>>(base_dir: P) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
        }
    }

    fn snapshot_path(&self) -> PathBuf {
        self.base_dir.join("state").join("accounts.snapshot")
    }

    fn single_account_path(&self, address: &Hash512) -> PathBuf {
        let hex = address.to_hex();
        self.base_dir
            .join("accounts")
            .join(&hex[0..2])
            .join(&hex[2..4])
            .join(format!("{}.acc", hex))
    }

    fn legacy_account_path(&self, address: &Hash512) -> PathBuf {
        self.base_dir
            .join("accounts")
            .join(format!("{}.acc", address.to_hex()))
    }

    /// Serializa un mapa de cuentas al formato canónico `ACC1`.
    pub fn encode_snapshot_bytes(accounts: &HashMap<Hash512, AccountEntry>) -> Vec<u8> {
        let count = accounts.len();
        // 4B Magic + 4B Count + count * (64B Address + 32B Entry)
        let total_size = 8 + count * (64 + AccountEntry::SERIALIZED_SIZE);
        let mut buf = Vec::with_capacity(total_size);

        buf.extend_from_slice(&ACCOUNT_SNAPSHOT_MAGIC_V1.to_le_bytes());
        buf.extend_from_slice(&(count as u32).to_le_bytes());

        // Orden determinista para consistencia de snapshots
        let mut sorted_keys: Vec<&Hash512> = accounts.keys().collect();
        sorted_keys.sort_unstable();

        for addr in sorted_keys {
            if let Some(entry) = accounts.get(addr) {
                buf.extend_from_slice(addr.as_bytes());
                buf.extend_from_slice(&entry.to_bytes());
            }
        }
        buf
    }

    /// Deserializa un mapa de cuentas desde bytes canónicos `ACC1`.
    pub fn decode_snapshot_bytes(raw: &[u8]) -> Result<HashMap<Hash512, AccountEntry>, StorageError> {
        if raw.len() < 8 {
            return Err(StorageError::SerializationError(
                "Instantánea de cuentas corrupta: cabecera incompleta".into(),
            ));
        }

        let magic = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        if magic != ACCOUNT_SNAPSHOT_MAGIC_V1 {
            return Err(StorageError::SerializationError(format!(
                "Magic inválido en instantánea de cuentas: esperado 0x{:X}, encontrado 0x{:X}",
                ACCOUNT_SNAPSHOT_MAGIC_V1, magic
            )));
        }

        let count = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
        let entry_size = 64 + AccountEntry::SERIALIZED_SIZE; // 96 bytes

        let expected_len = count
            .checked_mul(entry_size)
            .and_then(|n| n.checked_add(8))
            .ok_or_else(|| {
                StorageError::SerializationError("Desbordamiento de tamaño en instantánea de cuentas".into())
            })?;
        if raw.len() != expected_len {
            return Err(StorageError::SerializationError(
                "Instantánea de cuentas truncada o con bytes residuales".into(),
            ));
        }

        let mut accounts = HashMap::with_capacity(count.min(100_000));
        let mut offset = 8;

        for _ in 0..count {
            let addr = Hash512::try_from_slice(&raw[offset..offset + 64])
                .map_err(|e| StorageError::SerializationError(e.to_string()))?;
            offset += 64;

            let entry = AccountEntry::from_bytes(&raw[offset..offset + AccountEntry::SERIALIZED_SIZE])
                .map_err(|e| StorageError::SerializationError(e.to_string()))?;
            offset += AccountEntry::SERIALIZED_SIZE;

            accounts.insert(addr, entry);
        }

        Ok(accounts)
    }

    /// Guarda una instantánea atómica de todas las cuentas con verificación de integridad BLAKE3-512.
    pub fn save_snapshot(&self, accounts: &HashMap<Hash512, AccountEntry>) -> Result<(), StorageError> {
        let buf = Self::encode_snapshot_bytes(accounts);
        AtomicFile::write_with_checksum(self.snapshot_path(), &buf)
    }

    /// Carga la instantánea atómica del conjunto de cuentas validando su checksum BLAKE3-512.
    pub fn load_snapshot(&self) -> Result<HashMap<Hash512, AccountEntry>, StorageError> {
        let path = self.snapshot_path();
        if !path.exists() {
            return Ok(HashMap::new());
        }

        let raw = AtomicFile::read_with_checksum(path)?;
        Self::decode_snapshot_bytes(&raw)
    }

    /// Guarda un registro de cuenta individual en disco con checksum BLAKE3-512 y sharding.
    pub fn put_account(&self, address: &Hash512, entry: &AccountEntry) -> Result<(), StorageError> {
        let bytes = entry.to_bytes();
        AtomicFile::write_with_checksum(self.single_account_path(address), &bytes)
    }

    /// Obtiene un registro de cuenta individual en disco validando checksum BLAKE3-512.
    pub fn get_account(&self, address: &Hash512) -> Result<Option<AccountEntry>, StorageError> {
        let sharded = self.single_account_path(address);
        let bytes = if sharded.exists() {
            AtomicFile::read_with_checksum(sharded)?
        } else {
            let legacy = self.legacy_account_path(address);
            if !legacy.exists() {
                return Ok(None);
            }
            // R2-M10: Exigir siempre checksum BLAKE3-512 válido sin fallback silencioso ante truncamiento
            AtomicFile::read_with_checksum(&legacy)?
        };
        let entry = AccountEntry::from_bytes(&bytes)
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;
        Ok(Some(entry))
    }

    /// Computa la raíz criptográfica de estado (State Root) determinista sobre el mapa de cuentas.
    pub fn compute_state_root(accounts: &HashMap<Hash512, AccountEntry>) -> Hash512 {
        if accounts.is_empty() {
            return hash512_with_domain(DOMAIN_ACCOUNT_STATE_ROOT, b"EMPTY_ACCOUNT_STATE");
        }

        let mut sorted_keys: Vec<&Hash512> = accounts.keys().collect();
        sorted_keys.sort_unstable();

        let mut data = Vec::with_capacity(sorted_keys.len() * (64 + AccountEntry::SERIALIZED_SIZE));
        for addr in sorted_keys {
            if let Some(entry) = accounts.get(addr) {
                data.extend_from_slice(addr.as_bytes());
                data.extend_from_slice(&entry.to_bytes());
            }
        }

        hash512_with_domain(DOMAIN_ACCOUNT_STATE_ROOT, &data)
    }
}
