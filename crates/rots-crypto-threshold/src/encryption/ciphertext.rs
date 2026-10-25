//! Representación del texto cifrado por umbral para transacciones de la mempool.

use crate::error::ThresholdError;

/// Longitud del punto comprimido Ristretto255 (32 bytes).
pub const EPHEMERAL_PUBKEY_SIZE: usize = 32;

/// Longitud del tag de autenticación MAC BLAKE3-512 (64 bytes).
pub const AUTH_TAG_SIZE: usize = 64;

/// Texto cifrado bajo la clave pública maestra del comité BFT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdCiphertext {
    /// Clave efímera pública $R = r \cdot G$ comprimida (32 bytes).
    pub ephemeral_pubkey: [u8; EPHEMERAL_PUBKEY_SIZE],
    /// Tag de autenticación MAC para verificar integridad y no maleabilidad (64 bytes).
    pub auth_tag: [u8; AUTH_TAG_SIZE],
    /// Datos de la transacción cifrados simétricamente.
    pub ciphertext: Vec<u8>,
}

impl ThresholdCiphertext {
    /// Serializa el texto cifrado a bytes: [32B R][64B Tag][Ciphertext].
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(EPHEMERAL_PUBKEY_SIZE + AUTH_TAG_SIZE + self.ciphertext.len());
        buf.extend_from_slice(&self.ephemeral_pubkey);
        buf.extend_from_slice(&self.auth_tag);
        buf.extend_from_slice(&self.ciphertext);
        buf
    }

    /// Deserializa el texto cifrado a partir de una secuencia de bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ThresholdError> {
        if bytes.len() < EPHEMERAL_PUBKEY_SIZE + AUTH_TAG_SIZE {
            return Err(ThresholdError::Serialization(
                "Longitud insuficiente para texto cifrado por umbral".into(),
            ));
        }

        let mut ephemeral_pubkey = [0u8; EPHEMERAL_PUBKEY_SIZE];
        ephemeral_pubkey.copy_from_slice(&bytes[0..EPHEMERAL_PUBKEY_SIZE]);

        let mut auth_tag = [0u8; AUTH_TAG_SIZE];
        auth_tag.copy_from_slice(&bytes[EPHEMERAL_PUBKEY_SIZE..EPHEMERAL_PUBKEY_SIZE + AUTH_TAG_SIZE]);

        let ciphertext = bytes[EPHEMERAL_PUBKEY_SIZE + AUTH_TAG_SIZE..].to_vec();

        Ok(Self {
            ephemeral_pubkey,
            auth_tag,
            ciphertext,
        })
    }
}
