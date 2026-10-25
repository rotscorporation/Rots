//! Definición y validación del enmarcado binario seguro de la capa de red P2P de ROTS.

use rots_crypto_hash::{hash512_with_domain, Hash512};

use crate::error::NetworkError;

/// Bytes mágicos que identifican el protocolo ROTS ("ROTS").
pub const NETWORK_MAGIC: [u8; 4] = [0x52, 0x4F, 0x54, 0x53];

/// Dominio de separación estricto para las sumas de comprobación del enmarcado de red.
pub const DOMAIN_NETWORK_FRAME: &[u8] = b"ROTS-NET-FRAME-V1";

/// Tamaño máximo permitido para la carga útil de un marco (16 Megabytes).
pub const MAX_FRAME_PAYLOAD_SIZE: usize = 16 * 1024 * 1024;

/// Tamaño de la cabecera fija del marco: 4 (Magic) + 1 (Type) + 4 (Length) + 64 (BLAKE3-512 Checksum) = 73 bytes.
pub const FRAME_HEADER_SIZE: usize = 4 + 1 + 4 + 64;

/// Estructura de un marco de red procesado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkFrame {
    /// Tipo de mensaje contenido en el marco.
    pub message_type: u8,
    /// Carga útil binaria serializada.
    pub payload: Vec<u8>,
}

impl NetworkFrame {
    /// Crea un nuevo marco con el tipo y la carga útil especificados.
    pub fn new(message_type: u8, payload: Vec<u8>) -> Result<Self, NetworkError> {
        if payload.len() > MAX_FRAME_PAYLOAD_SIZE {
            return Err(NetworkError::FrameTooLarge {
                size: payload.len(),
                max: MAX_FRAME_PAYLOAD_SIZE,
            });
        }
        Ok(Self {
            message_type,
            payload,
        })
    }

    /// Calcula la suma de comprobación BLAKE3-512 de 64 bytes para este tipo y carga útil.
    pub fn compute_checksum(message_type: u8, payload: &[u8]) -> Hash512 {
        let mut data = Vec::with_capacity(4 + 1 + payload.len());
        data.extend_from_slice(&NETWORK_MAGIC);
        data.push(message_type);
        data.extend_from_slice(payload);
        hash512_with_domain(DOMAIN_NETWORK_FRAME, &data)
    }

    /// Serializa el marco completo a una secuencia de bytes lista para transmitir por el socket.
    pub fn serialize(&self) -> Vec<u8> {
        let payload_len = self.payload.len() as u32;
        let checksum = Self::compute_checksum(self.message_type, &self.payload);

        let mut buf = Vec::with_capacity(FRAME_HEADER_SIZE + self.payload.len());
        buf.extend_from_slice(&NETWORK_MAGIC);
        buf.push(self.message_type);
        buf.extend_from_slice(&payload_len.to_le_bytes());
        buf.extend_from_slice(checksum.as_bytes());
        buf.extend_from_slice(&self.payload);
        buf
    }

    /// Decodifica la cabecera fija de 73 bytes y valida los bytes mágicos y el tamaño.
    pub fn decode_header(header_bytes: &[u8]) -> Result<(u8, u32, Hash512), NetworkError> {
        if header_bytes.len() < FRAME_HEADER_SIZE {
            return Err(NetworkError::Serialization("Cabecera de marco incompleta".into()));
        }

        let magic: [u8; 4] = header_bytes[0..4].try_into().unwrap();
        if magic != NETWORK_MAGIC {
            return Err(NetworkError::InvalidMagic(magic));
        }

        let message_type = header_bytes[4];
        let payload_len = u32::from_le_bytes(header_bytes[5..9].try_into().unwrap());

        if (payload_len as usize) > MAX_FRAME_PAYLOAD_SIZE {
            return Err(NetworkError::FrameTooLarge {
                size: payload_len as usize,
                max: MAX_FRAME_PAYLOAD_SIZE,
            });
        }

        let checksum = Hash512::try_from_slice(&header_bytes[9..73])
            .map_err(|e| NetworkError::Serialization(e.to_string()))?;

        Ok((message_type, payload_len, checksum))
    }

    /// Verifica la suma de comprobación del marco recibido contra los datos de la carga útil.
    pub fn verify_payload(&self, expected_checksum: &Hash512) -> Result<(), NetworkError> {
        let actual_checksum = Self::compute_checksum(self.message_type, &self.payload);
        if &actual_checksum != expected_checksum {
            return Err(NetworkError::CorruptedChecksum);
        }
        Ok(())
    }
}
