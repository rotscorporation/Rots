//! Definición y validación del enmarcado binario seguro de la capa de red P2P de ROTS.

use rots_crypto_hash::{Blake3XofHasher, Hash512};

use crate::error::NetworkError;

/// Bytes mágicos que identifican el protocolo ROTS ("ROTS").
pub const NETWORK_MAGIC: [u8; 4] = [0x52, 0x4F, 0x54, 0x53];

/// Dominio de separación estricto para las sumas de comprobación del enmarcado de red.
pub const DOMAIN_NETWORK_FRAME: &[u8] = b"ROTS-NET-FRAME-V1";

/// Tamaño máximo permitido para la carga útil de un marco (16 Megabytes).
pub const MAX_FRAME_PAYLOAD_SIZE: usize = 16 * 1024 * 1024;

/// Tamaño de la cabecera fija del marco: 4 (Magic) + 1 (Type) + 4 (Length) + 64 (BLAKE3-512 Checksum) = 73 bytes.
pub const FRAME_HEADER_SIZE: usize = 4 + 1 + 4 + 64;

/// Bit de bandera en `message_type` (MSB `0x80`) que indica carga útil comprimida con `zstd`.
pub const FRAME_COMPRESSED_FLAG: u8 = 0x80;

/// Umbral mínimo en bytes a partir del cual se intenta comprimir la carga útil con `zstd`.
pub const COMPRESSION_MIN_BYTES: usize = 512;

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
        let mut hasher = Blake3XofHasher::new_with_domain(DOMAIN_NETWORK_FRAME);
        hasher.update(&NETWORK_MAGIC);
        hasher.update(&[message_type]);
        hasher.update(payload);
        hasher.finalize_512()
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

    /// Devuelve una copia (o versión comprimida con `zstd` nivel 3) si `payload.len() >= 512`
    /// y la compresión reduce el tamaño. Marca `FRAME_COMPRESSED_FLAG` en `message_type`.
    pub fn compress_if_beneficial(&self) -> Self {
        if self.payload.len() >= COMPRESSION_MIN_BYTES
            && (self.message_type & FRAME_COMPRESSED_FLAG) == 0
        {
            if let Ok(compressed) = zstd::bulk::compress(&self.payload, 3) {
                if compressed.len() < self.payload.len() {
                    return Self {
                        message_type: self.message_type | FRAME_COMPRESSED_FLAG,
                        payload: compressed,
                    };
                }
            }
        }
        self.clone()
    }

    /// Si el marco tiene `FRAME_COMPRESSED_FLAG`, descomprime `payload` con streaming acotado anti-zip-bomb
    /// (`MAX_FRAME_PAYLOAD_SIZE`), exigiendo un único frame zstd estándar sin bytes residuales (A-12 / AUD-B05).
    pub fn decompress_if_needed(&mut self) -> Result<(), NetworkError> {
        self.decompress_with_limit(MAX_FRAME_PAYLOAD_SIZE)
    }

    /// Si el marco tiene `FRAME_COMPRESSED_FLAG`, descomprime `payload` con streaming acotado a
    /// `max_payload_size` y rechaza salidas mayores tanto comprimidas como sin comprimir (AUD16-M01).
    pub fn decompress_with_limit(&mut self, max_payload_size: usize) -> Result<(), NetworkError> {
        if (self.message_type & FRAME_COMPRESSED_FLAG) != 0 {
            use std::io::Read;
            if self.payload.len() < 4
                || u32::from_le_bytes(self.payload[0..4].try_into().unwrap()) != 0xFD2F_B528
            {
                return Err(NetworkError::Serialization(
                    "Frame comprimido no comienza con un frame zstd estándar".into(),
                ));
            }
            let mut cursor = std::io::Cursor::new(self.payload.as_slice());
            let mut decoder = zstd::stream::read::Decoder::with_buffer(&mut cursor)
                .map_err(|e| {
                    NetworkError::Serialization(format!("Error inicializando decoder zstd: {e}"))
                })?
                .single_frame();
            // AUD6-M03: Acotar ventana zstd a 16 MiB (2^24) para impedir reserva de 128 MiB por frame
            decoder.window_log_max(24).map_err(|e| {
                NetworkError::Serialization(format!("Error configurando window_log_max zstd: {e}"))
            })?;
            let init_cap = self.payload.len().saturating_mul(2).min(64 * 1024).min(max_payload_size);
            let mut decompressed = Vec::with_capacity(init_cap);
            decoder
                .by_ref()
                .take((max_payload_size as u64).saturating_add(1))
                .read_to_end(&mut decompressed)
                .map_err(|e| {
                    NetworkError::Serialization(format!("Error descomprimiendo frame zstd: {e}"))
                })?;
            drop(decoder);
            if decompressed.len() > max_payload_size {
                return Err(NetworkError::FrameTooLarge {
                    size: decompressed.len(),
                    max: max_payload_size,
                });
            }
            if (cursor.position() as usize) != self.payload.len() {
                return Err(NetworkError::Serialization(
                    "Frame zstd contiene bytes residuales o frames concatenados".into(),
                ));
            }
            self.payload = decompressed;
            self.message_type &= !FRAME_COMPRESSED_FLAG;
        } else if self.payload.len() > max_payload_size {
            return Err(NetworkError::FrameTooLarge {
                size: self.payload.len(),
                max: max_payload_size,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aud6_m03_zstd_rejects_excessive_window_log_128mib() {
        // Frame zstd estándar (magic 0xFD2FB528) con Window_Descriptor = 0x88 -> windowLog = 10 + 17 = 27 (128 MiB)
        // FHD = 0x00 (single_segment=0, content_checksum=0, dict_id=0), Window_Descriptor = 0x88, bloque vacío last=1 (3 bytes 0x01,0x00,0x00)
        let malicious_zstd = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x88, 0x01, 0x00, 0x00];
        let mut frame = NetworkFrame {
            message_type: FRAME_COMPRESSED_FLAG | 0x01,
            payload: malicious_zstd,
        };
        let res = frame.decompress_if_needed();
        assert!(
            res.is_err(),
            "Frame zstd con windowLog=27 (128 MiB) debe ser rechazado por window_log_max(24)"
        );
    }
}
