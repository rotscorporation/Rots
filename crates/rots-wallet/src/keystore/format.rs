//! Formato de archivo binario canónico del Keystore de ROTS.

use rots_crypto_hash::Hash512;

use crate::error::WalletError;
use crate::scheme::PqcScheme;

/// Bytes mágicos que identifican un archivo de billetera ROTS ("ROTW").
pub const KEYSTORE_MAGIC: [u8; 4] = [0x52, 0x4F, 0x54, 0x57];

/// Versión 1 (legada, sin parámetros KDF explícitos).
pub const KEYSTORE_VERSION_V1: u32 = 1;

/// Versión actual del formato de keystore (V2: parámetros Argon2id explícitos + MAC de cabecera completa).
pub const KEYSTORE_VERSION_CURRENT: u32 = 2;

/// Tamaño máximo permitido de clave pública/privada serializada (64 KiB) contra DoS.
pub const MAX_KEYSTORE_KEY_SIZE: usize = 64 * 1024;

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
    /// Coste de memoria Argon2id en KiB.
    pub argon_m_cost: u32,
    /// Iteraciones Argon2id.
    pub argon_t_cost: u32,
    /// Paralelismo Argon2id.
    pub argon_p_cost: u32,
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
    /// V2: [Magic (4B)][Version=2 (4B)][Scheme (1B)][Created (8B)][M_Cost (4B)][T_Cost (4B)][P_Cost (4B)]
    ///     [Salt (32B)][Nonce (32B)][Address (64B)][PK Len (4B)][PK Bytes][Tag (64B)][SK Len (4B)][Encrypted SK Bytes]
    /// V1: igual sin los 12 bytes de parámetros Argon2id.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&KEYSTORE_MAGIC);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.push(self.scheme.as_u8());
        buf.extend_from_slice(&self.created_at.to_le_bytes());
        if self.version >= KEYSTORE_VERSION_CURRENT {
            buf.extend_from_slice(&self.argon_m_cost.to_le_bytes());
            buf.extend_from_slice(&self.argon_t_cost.to_le_bytes());
            buf.extend_from_slice(&self.argon_p_cost.to_le_bytes());
        }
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

    /// Deserializa un keystore (V1 o V2) desde bytes validando integridad de cabecera y límites.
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

        if version != KEYSTORE_VERSION_V1 && version != KEYSTORE_VERSION_CURRENT {
            return Err(WalletError::UnsupportedVersion(version));
        }

        let scheme = PqcScheme::try_from(bytes[offset])?;
        offset += 1;

        let created_at = u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        offset += 8;

        let (argon_m_cost, argon_t_cost, argon_p_cost) = if version == KEYSTORE_VERSION_CURRENT {
            if bytes.len() < min_header_size + 12 {
                return Err(WalletError::CorruptedKeystore(
                    "Archivo de billetera V2 truncado".into(),
                ));
            }
            let m = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
            let t = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap());
            let p = u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap());
            offset += 12;
            (m, t, p)
        } else {
            (
                crate::kdf::DEFAULT_ARGON_M_COST,
                crate::kdf::DEFAULT_ARGON_T_COST,
                crate::kdf::DEFAULT_ARGON_P_COST,
            )
        };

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
        if pk_len > MAX_KEYSTORE_KEY_SIZE {
            return Err(WalletError::CorruptedKeystore(
                "Longitud de clave pública excede límite máximo".into(),
            ));
        }

        let pk_end = offset
            .checked_add(pk_len)
            .ok_or_else(|| WalletError::CorruptedKeystore("Longitud de clave pública desbordada".into()))?;
        let tag_end = pk_end
            .checked_add(KEYSTORE_AUTH_TAG_SIZE)
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| WalletError::CorruptedKeystore("Longitud de cabecera desbordada".into()))?;
        if bytes.len() < tag_end {
            return Err(WalletError::CorruptedKeystore("Clave pública truncada".into()));
        }
        let public_key = bytes[offset..pk_end].to_vec();
        offset = pk_end;

        let mut auth_tag = [0u8; KEYSTORE_AUTH_TAG_SIZE];
        auth_tag.copy_from_slice(&bytes[offset..offset + KEYSTORE_AUTH_TAG_SIZE]);
        offset += KEYSTORE_AUTH_TAG_SIZE;

        let sk_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if sk_len > MAX_KEYSTORE_KEY_SIZE {
            return Err(WalletError::CorruptedKeystore(
                "Longitud de clave privada excede límite máximo".into(),
            ));
        }

        let sk_end = offset
            .checked_add(sk_len)
            .ok_or_else(|| WalletError::CorruptedKeystore("Longitud de clave privada desbordada".into()))?;
        if bytes.len() != sk_end {
            return Err(WalletError::CorruptedKeystore(
                "Longitud de archivo keystore inconsistente con el cuerpo cifrado".into(),
            ));
        }
        let encrypted_secret_key = bytes[offset..sk_end].to_vec();

        if rots_crypto_hash::hash512(&public_key) != address {
            return Err(WalletError::CorruptedKeystore(
                "La dirección del keystore no coincide con el hash de su clave pública".into(),
            ));
        }

        Ok(Self {
            version,
            scheme,
            created_at,
            argon_m_cost,
            argon_t_cost,
            argon_p_cost,
            salt,
            nonce,
            address,
            public_key,
            auth_tag,
            encrypted_secret_key,
        })
    }
}
