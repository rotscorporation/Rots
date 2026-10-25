//! Formato de archivo binario canónico del Keystore de ROTS.

use rots_crypto_hash::Hash512;

use crate::error::WalletError;
use crate::scheme::PqcScheme;

/// Bytes mágicos que identifican un archivo de billetera ROTS ("ROTW").
pub const KEYSTORE_MAGIC: [u8; 4] = [0x52, 0x4F, 0x54, 0x57];

/// Versión actual del formato de keystore.
pub const KEYSTORE_VERSION_CURRENT: u32 = 1;

/// Tamaño del nonce de cifrado simétrico (32 bytes).
pub const KEYSTORE_NONCE_SIZE: usize = 32;

/// Tamaño de la suma de comprobación MAC de autenticación (64 bytes).
pub const KEYSTORE_AUTH_TAG_SIZE: usize = 64;

/// Estructura de datos completa almacenada en el archivo de billetera `.rots`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeystoreData {
    /// Versión del formato.
    pub version: u32,
    /// Esquema post-cuántico utilizado.
    pub scheme: PqcScheme,
    /// Timestamp Unix de creación.
    pub created_at: u64,
    /// Sal aleatoria de 32 bytes para Argon2id.
    pub salt: [u8; 32],
    /// Nonce aleatorio de 32 bytes para el cifrado simétrico.
    pub nonce: [u8; KEYSTORE_NONCE_SIZE],
    /// Dirección pública calculada con BLAKE3-512 (64 bytes).
    pub address: Hash512,
    /// Clave pública sin cifrar (permite inspeccionar dirección sin pedir contraseña).
    pub public_key: Vec<u8>,
    /// Tag de autenticación MAC que valida la contraseña e integridad.
    pub auth_tag: [u8; KEYSTORE_AUTH_TAG_SIZE],
    /// Clave privada cifrada con la clave derivada de la contraseña.
    pub encrypted_secret_key: Vec<u8>,
}

impl KeystoreData {
    /// Serializa los datos del keystore a una secuencia de bytes binaria canónica:
    /// [Magic (4B)][Version (4B)][Scheme (1B)][Created (8B)][Salt (32B)][Nonce (32B)][Address (64B)]
    /// [PK Len (4B)][PK Bytes][Tag (64B)][SK Len (4B)][Encrypted SK Bytes]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&KEYSTORE_MAGIC);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.push(self.scheme.as_u8());
        buf.extend_from_slice(&self.created_at.to_le_bytes());
        buf.extend_from_slice(&self.salt);
        buf.extend_from_slice(&self.nonce);
        buf.extend_from_slice(self.address.as_bytes());

        buf.extend_from_slice(&(self.public_key.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.public_key);

        buf.extend_from_slice(&self.auth_tag);

        buf.extend_from_slice(&(self.encrypted_secret_key.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.encrypted_secret_key);

        buf
    }

    /// Deserializa un keystore desde bytes validando integridad de cabecera y límites.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WalletError> {
        let min_header_size = 4 + 4 + 1 + 8 + 32 + 32 + 64 + 4 + 64 + 4;
        if bytes.len() < min_header_size {
            return Err(WalletError::CorruptedKeystore("Archivo de billetera truncado".into()));
        }

        let magic: [u8; 4] = bytes[0..4].try_into().unwrap();
        if magic != KEYSTORE_MAGIC {
            return Err(WalletError::InvalidMagic(magic));
        }

        let mut offset = 4;
        let version = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        offset += 4;

        if version != KEYSTORE_VERSION_CURRENT {
            return Err(WalletError::UnsupportedVersion(version));
        }

        let scheme = PqcScheme::try_from(bytes[offset])?;
        offset += 1;

        let created_at = u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        offset += 8;

        let mut salt = [0u8; 32];
        salt.copy_from_slice(&bytes[offset..offset + 32]);
        offset += 32;

        let mut nonce = [0u8; KEYSTORE_NONCE_SIZE];
        nonce.copy_from_slice(&bytes[offset..offset + KEYSTORE_NONCE_SIZE]);
        offset += KEYSTORE_NONCE_SIZE;

        let address = Hash512::try_from_slice(&bytes[offset..offset + 64])
            .map_err(|e| WalletError::CorruptedKeystore(e.to_string()))?;
        offset += 64;

        let pk_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;

        if bytes.len() < offset + pk_len + KEYSTORE_AUTH_TAG_SIZE + 4 {
            return Err(WalletError::CorruptedKeystore("Clave pública truncada".into()));
        }
        let public_key = bytes[offset..offset + pk_len].to_vec();
        offset += pk_len;

        let mut auth_tag = [0u8; KEYSTORE_AUTH_TAG_SIZE];
        auth_tag.copy_from_slice(&bytes[offset..offset + KEYSTORE_AUTH_TAG_SIZE]);
        offset += KEYSTORE_AUTH_TAG_SIZE;

        let sk_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;

        if bytes.len() < offset + sk_len {
            return Err(WalletError::CorruptedKeystore("Cuerpo de clave privada truncado".into()));
        }
        let encrypted_secret_key = bytes[offset..offset + sk_len].to_vec();

        Ok(Self {
            version,
            scheme,
            created_at,
            salt,
            nonce,
            address,
            public_key,
            auth_tag,
            encrypted_secret_key,
        })
    }
}
