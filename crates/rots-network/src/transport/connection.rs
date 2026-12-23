//! Conexión TCP enmarcada asíncrona para transporte seguro de mensajes ROTS.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use rots_crypto_hash::Hash512;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use zeroize::Zeroize;

use crate::codec::frame::{NetworkFrame, FRAME_HEADER_SIZE, MAX_FRAME_PAYLOAD_SIZE};
use crate::error::NetworkError;
use crate::message::codec::MessageCodec;
use crate::message::types::{MessageType, NetworkMessage};
use crate::transport::cipher::{
    compute_session_transcript, kem_decaps, kem_encaps, kem_keygen, RxCipher, SessionCipher,
    TxCipher, SESSION_TAG_SIZE,
};

const WRITE_TIMEOUT: Duration = Duration::from_secs(15);

/// Umbral a partir del cual un mensaje `Bulk` se divide en chunks anti-HOL (32 KiB).
pub const CHUNK_THRESHOLD_BYTES: usize = 32 * 1024;
/// Tamaño de cada fragmento de chunking anti-HOL (16 KiB).
pub const CHUNK_SIZE_BYTES: usize = 16 * 1024;
/// Máximo de flujos fragmentados concurrentes por peer (protección anti-OOM).
const MAX_CONCURRENT_CHUNK_STREAMS: usize = 8;

/// TTL máximo para un flujo fragmentado incompleto (M-12 anti-DoS).
const CHUNK_STREAM_TTL: Duration = Duration::from_secs(30);

/// Estado de reensamblaje para un mensaje grande fragmentado en chunks anti-HOL.
struct ChunkAssembly {
    orig_msg_type: u8,
    total_chunks: u16,
    received_count: u16,
    chunks: Vec<Option<Vec<u8>>>,
    total_bytes: usize,
    created_at: std::time::Instant,
}

/// Lee y valida un marco de red desde cualquier lector asíncrono sin pánicos.
async fn recv_frame_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<NetworkFrame, NetworkError> {
    recv_frame_from_with_limit(reader, crate::codec::MAX_FRAME_PAYLOAD_SIZE).await
}

/// Lee y valida un marco de red aplicando un límite estricto `max_payload_size` ANTES de asignar RAM (AUD9-M03).
async fn recv_frame_from_with_limit<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_payload_size: usize,
) -> Result<NetworkFrame, NetworkError> {
    let mut header_buf = [0u8; FRAME_HEADER_SIZE];
    reader.read_exact(&mut header_buf).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            NetworkError::ConnectionClosed
        } else {
            NetworkError::Io(e)
        }
    })?;

    let (msg_type, payload_len, expected_checksum) = NetworkFrame::decode_header(&header_buf)?;

    // VULN-ROTS-013 / AUD9-M03: Rechazar payload excesivo antes de asignar buffer en RAM.
    let total_len = payload_len as usize;
    if total_len > max_payload_size {
        return Err(NetworkError::FrameTooLarge {
            size: total_len,
            max: max_payload_size,
        });
    }
    let initial_cap = std::cmp::min(total_len, 64 * 1024);
    let mut payload_buf = Vec::with_capacity(initial_cap);
    let mut bytes_read = 0;
    let mut chunk_buf = [0u8; 16 * 1024];

    while bytes_read < total_len {
        let to_read = std::cmp::min(total_len - bytes_read, chunk_buf.len());
        let n = reader.read(&mut chunk_buf[..to_read]).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                NetworkError::ConnectionClosed
            } else {
                NetworkError::Io(e)
            }
        })?;
        if n == 0 {
            return Err(NetworkError::ConnectionClosed);
        }
        payload_buf.extend_from_slice(&chunk_buf[..n]);
        bytes_read += n;
    }

    let frame = NetworkFrame {
        message_type: msg_type,
        payload: payload_buf,
    };

    frame.verify_payload(&expected_checksum)?;

    Ok(frame)
}

/// Envía un marco de red completo por cualquier escritor asíncrono con timeout estricto de escritura.
async fn send_frame_to<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &NetworkFrame,
) -> Result<(), NetworkError> {
    let serialized = frame.serialize();
    tokio::time::timeout(WRITE_TIMEOUT, async {
        writer.write_all(&serialized).await?;
        writer.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| NetworkError::Timeout)??;
    Ok(())
}

/// Mitad de lectura de una conexión TCP enmarcada (permite lectura concurrente cancel-safe sin corrupción de tramas).
pub struct FramedReader {
    reader: OwnedReadHalf,
    peer_addr: SocketAddr,
    read_timeout: Duration,
    rx_cipher: Option<RxCipher>,
    chunk_streams: HashMap<u32, ChunkAssembly>,
}

impl FramedReader {
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn set_cipher(&mut self, cipher: RxCipher) {
        self.rx_cipher = Some(cipher);
    }

    pub async fn recv_frame(&mut self) -> Result<NetworkFrame, NetworkError> {
        let mut frame = tokio::time::timeout(self.read_timeout, recv_frame_from(&mut self.reader))
            .await
            .map_err(|_| NetworkError::Timeout)??;
        if let Some(ref mut cipher) = self.rx_cipher {
            frame.payload = cipher.open(frame.message_type, &frame.payload)?;
        }
        frame.decompress_if_needed()?;
        Ok(frame)
    }

    pub async fn recv_message(&mut self) -> Result<NetworkMessage, NetworkError> {
        loop {
            let frame = self.recv_frame().await?;
            // AUD7-M06: Purgar siempre flujos ChunkedFrame expirados en cada mensaje recibido
            // (incluyendo mensajes no-chunked como Ping/Pong) para evitar retención indefinida de RAM.
            let now_inst = std::time::Instant::now();
            if !self.chunk_streams.is_empty() {
                self.chunk_streams
                    .retain(|_, st| now_inst.duration_since(st.created_at) <= CHUNK_STREAM_TTL);
            }
            let msg_type = MessageType::try_from(frame.message_type)?;
            if msg_type != MessageType::ChunkedFrame {
                return MessageCodec::decode(msg_type, &frame.payload);
            }

            // Formato ChunkedFrame: [stream_id: u32][chunk_idx: u16][total_chunks: u16][orig_msg_type: u8][data...]
            if frame.payload.len() < 9 {
                return Err(NetworkError::Serialization("ChunkedFrame truncado".into()));
            }
            let stream_id = u32::from_le_bytes(frame.payload[0..4].try_into().unwrap());
            let chunk_idx = u16::from_le_bytes(frame.payload[4..6].try_into().unwrap());
            let total_chunks = u16::from_le_bytes(frame.payload[6..8].try_into().unwrap());
            let orig_msg_type = frame.payload[8];
            let chunk_data = &frame.payload[9..];

            // R2-A11: Acotar total_chunks <= 2048 y rechazar chunks vacíos para impedir amplificación RAM
            const MAX_CHUNKS_PER_STREAM: u16 = 2048;
            if total_chunks == 0
                || total_chunks > MAX_CHUNKS_PER_STREAM
                || chunk_idx >= total_chunks
                || chunk_data.is_empty()
            {
                return Err(NetworkError::Serialization(
                    "Índices o longitud inválidos en ChunkedFrame".into(),
                ));
            }
            // M-12: Exigir cuota agregada por peer <= MAX_FRAME_PAYLOAD_SIZE
            let pending_all_bytes: usize = self.chunk_streams.values().map(|st| st.total_bytes).sum();
            if pending_all_bytes.saturating_add(chunk_data.len()) > MAX_FRAME_PAYLOAD_SIZE {
                return Err(NetworkError::FrameTooLarge {
                    size: pending_all_bytes.saturating_add(chunk_data.len()),
                    max: MAX_FRAME_PAYLOAD_SIZE,
                });
            }
            if !self.chunk_streams.contains_key(&stream_id)
                && self.chunk_streams.len() >= MAX_CONCURRENT_CHUNK_STREAMS
            {
                return Err(NetworkError::Serialization(
                    "Demasiados flujos ChunkedFrame concurrentes".into(),
                ));
            }

            let assembly = self.chunk_streams.entry(stream_id).or_insert_with(|| ChunkAssembly {
                orig_msg_type,
                total_chunks,
                received_count: 0,
                chunks: vec![None; total_chunks as usize],
                total_bytes: 0,
                created_at: now_inst,
            });

            if assembly.total_chunks != total_chunks || assembly.orig_msg_type != orig_msg_type {
                self.chunk_streams.remove(&stream_id);
                return Err(NetworkError::Serialization(
                    "Metadatos inconsistentes en ChunkedFrame".into(),
                ));
            }

            let slot = &mut assembly.chunks[chunk_idx as usize];
            if slot.is_some() {
                // AUD7-M06: Rechazar chunks duplicados inmediatamente para evitar bucles de CPU infinitos.
                self.chunk_streams.remove(&stream_id);
                return Err(NetworkError::Serialization(
                    "Chunk duplicado en ChunkedFrame".into(),
                ));
            }
            let new_total = assembly.total_bytes.saturating_add(chunk_data.len());
            if new_total > MAX_FRAME_PAYLOAD_SIZE {
                self.chunk_streams.remove(&stream_id);
                return Err(NetworkError::FrameTooLarge {
                    size: new_total,
                    max: MAX_FRAME_PAYLOAD_SIZE,
                });
            }
            assembly.total_bytes = new_total;
            *slot = Some(chunk_data.to_vec());
            assembly.received_count += 1;

            if assembly.received_count == assembly.total_chunks {
                let completed = self.chunk_streams.remove(&stream_id).unwrap();
                let mut full_payload = Vec::with_capacity(completed.total_bytes);
                for part in completed.chunks.into_iter().flatten() {
                    full_payload.extend_from_slice(&part);
                }
                let mut reconstructed = NetworkFrame {
                    message_type: completed.orig_msg_type,
                    payload: full_payload,
                };
                reconstructed.decompress_if_needed()?;
                let decoded_type = MessageType::try_from(reconstructed.message_type)?;
                return MessageCodec::decode(decoded_type, &reconstructed.payload);
            }
        }
    }
}

/// Mitad de escritura de una conexión TCP enmarcada.
pub struct FramedWriter {
    writer: OwnedWriteHalf,
    peer_addr: SocketAddr,
    tx_cipher: Option<TxCipher>,
    next_stream_id: u32,
}

impl FramedWriter {
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn set_cipher(&mut self, cipher: TxCipher) {
        self.tx_cipher = Some(cipher);
    }

    pub async fn send_frame(&mut self, frame: &NetworkFrame) -> Result<(), NetworkError> {
        let prepared = frame.compress_if_beneficial();
        if let Some(ref mut cipher) = self.tx_cipher {
            if prepared.payload.len().saturating_add(SESSION_TAG_SIZE) > MAX_FRAME_PAYLOAD_SIZE {
                return Err(NetworkError::FrameTooLarge {
                    size: prepared.payload.len().saturating_add(SESSION_TAG_SIZE),
                    max: MAX_FRAME_PAYLOAD_SIZE,
                });
            }
            let encrypted = cipher.seal(prepared.message_type, &prepared.payload)?;
            let enc_frame = NetworkFrame::new(prepared.message_type, encrypted)?;
            send_frame_to(&mut self.writer, &enc_frame).await
        } else {
            send_frame_to(&mut self.writer, &prepared).await
        }
    }

    /// Prepara los marcos de un mensaje grande fragmentándolo en chunks de 16 KiB si supera `CHUNK_THRESHOLD_BYTES`.
    /// Permite al bucle del writer intercalar mensajes críticos entre chunks sin Head-of-Line blocking.
    pub fn prepare_chunked_frames(&mut self, msg: &NetworkMessage) -> Result<Vec<NetworkFrame>, NetworkError> {
        let payload = MessageCodec::encode(msg);
        let msg_type = msg.message_type() as u8;
        let base_frame = NetworkFrame::new(msg_type, payload)?.compress_if_beneficial();

        if base_frame.payload.len() <= CHUNK_THRESHOLD_BYTES {
            return Ok(vec![base_frame]);
        }

        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(1);

        let parts: Vec<&[u8]> = base_frame.payload.chunks(CHUNK_SIZE_BYTES).collect();
        let total_chunks = u16::try_from(parts.len()).map_err(|_| NetworkError::FrameTooLarge {
            size: base_frame.payload.len(),
            max: MAX_FRAME_PAYLOAD_SIZE,
        })?;

        let mut frames = Vec::with_capacity(parts.len());
        for (idx, part) in parts.into_iter().enumerate() {
            let mut chunk_payload = Vec::with_capacity(9 + part.len());
            chunk_payload.extend_from_slice(&stream_id.to_le_bytes());
            chunk_payload.extend_from_slice(&(idx as u16).to_le_bytes());
            chunk_payload.extend_from_slice(&total_chunks.to_le_bytes());
            chunk_payload.push(base_frame.message_type);
            chunk_payload.extend_from_slice(part);
            frames.push(NetworkFrame::new(MessageType::ChunkedFrame as u8, chunk_payload)?);
        }
        Ok(frames)
    }

    pub async fn send_message(&mut self, msg: &NetworkMessage) -> Result<(), NetworkError> {
        let payload = MessageCodec::encode(msg);
        let msg_type = msg.message_type() as u8;
        let frame = NetworkFrame::new(msg_type, payload)?;
        self.send_frame(&frame).await
    }
}

/// Envuelve un stream TCP aplicando la delimitación y validación estricta de marcos binarios.
pub struct FramedConnection {
    stream: TcpStream,
    peer_addr: SocketAddr,
    tx_cipher: Option<TxCipher>,
    rx_cipher: Option<RxCipher>,
    session_transcript: Option<Hash512>,
}

impl FramedConnection {
    /// Inicializa una conexión enmarcada a partir de un `TcpStream` establecido.
    pub fn new(stream: TcpStream, peer_addr: SocketAddr) -> Self {
        Self {
            stream,
            peer_addr,
            tx_cipher: None,
            rx_cipher: None,
            session_transcript: None,
        }
    }

    /// Hash de transcript ML-KEM-1024 de la sesión activa (para channel binding con la firma de desafío).
    pub fn session_transcript(&self) -> Option<Hash512> {
        self.session_transcript
    }

    /// Negocia cifrado de sesión post-cuántico ML-KEM-1024 como iniciador de la conexión.
    pub async fn perform_pqc_key_exchange_initiator(&mut self) -> Result<(), NetworkError> {
        let (ek_bytes, dk) = kem_keygen()?;
        let init_frame = NetworkFrame::new(0x07, ek_bytes.clone())?;
        send_frame_to(&mut self.stream, &init_frame).await?;
        // AUD9-M03: Limitar estrictamente el frame ML-KEM-1024 a 1,568 bytes antes de asignar RAM.
        const MLKEM1024_WIRE_SIZE: usize = 1568;
        let resp_frame = tokio::time::timeout(
            Duration::from_secs(10),
            recv_frame_from_with_limit(&mut self.stream, MLKEM1024_WIRE_SIZE),
        )
        .await
        .map_err(|_| NetworkError::Timeout)??;
        if resp_frame.message_type != 0x08 {
            return Err(NetworkError::HandshakeFailed(
                "Se esperaba respuesta ML-KEM (0x08)".into(),
            ));
        }
        let mut ss = kem_decaps(&dk, &resp_frame.payload)?;
        let transcript = compute_session_transcript(&ek_bytes, &resp_frame.payload);
        let (tx, rx) = SessionCipher::from_shared_secret_with_transcript(&ss, &transcript, true).split();
        ss.zeroize();
        self.tx_cipher = Some(tx);
        self.rx_cipher = Some(rx);
        self.session_transcript = Some(transcript);
        Ok(())
    }

    /// Negocia cifrado de sesión post-cuántico ML-KEM-1024 como respondedor de la conexión.
    pub async fn perform_pqc_key_exchange_responder(&mut self) -> Result<(), NetworkError> {
        // AUD9-M03: Limitar estrictamente el frame ML-KEM-1024 a 1,568 bytes antes de asignar RAM.
        const MLKEM1024_WIRE_SIZE: usize = 1568;
        let init_frame = tokio::time::timeout(
            Duration::from_secs(10),
            recv_frame_from_with_limit(&mut self.stream, MLKEM1024_WIRE_SIZE),
        )
        .await
        .map_err(|_| NetworkError::Timeout)??;
        if init_frame.message_type != 0x07 {
            return Err(NetworkError::HandshakeFailed(
                "Se esperaba inicio ML-KEM (0x07)".into(),
            ));
        }
        let (ct_bytes, mut ss) = kem_encaps(&init_frame.payload)?;
        let transcript = compute_session_transcript(&init_frame.payload, &ct_bytes);
        let resp_frame = NetworkFrame::new(0x08, ct_bytes)?;
        send_frame_to(&mut self.stream, &resp_frame).await?;
        let (tx, rx) =
            SessionCipher::from_shared_secret_with_transcript(&ss, &transcript, false).split();
        ss.zeroize();
        self.tx_cipher = Some(tx);
        self.rx_cipher = Some(rx);
        self.session_transcript = Some(transcript);
        Ok(())
    }

    /// Divide la conexión TCP en mitades independientes de lectura y escritura para evitar
    /// cancelaciones a mitad de trama en `tokio::select!` bajo tráfico bidireccional concurrente.
    pub fn into_split(self, read_timeout: Duration) -> (FramedReader, FramedWriter) {
        let (reader, writer) = self.stream.into_split();
        (
            FramedReader {
                reader,
                peer_addr: self.peer_addr,
                read_timeout,
                rx_cipher: self.rx_cipher,
                chunk_streams: HashMap::new(),
            },
            FramedWriter {
                writer,
                peer_addr: self.peer_addr,
                tx_cipher: self.tx_cipher,
                next_stream_id: 1,
            },
        )
    }

    /// Retorna la dirección del peer conectado.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Envía un marco de red binario completo a través del socket TCP (comprimido con zstd si aplica).
    pub async fn send_frame(&mut self, frame: &NetworkFrame) -> Result<(), NetworkError> {
        let prepared = frame.compress_if_beneficial();
        if let Some(ref mut cipher) = self.tx_cipher {
            if prepared.payload.len().saturating_add(SESSION_TAG_SIZE) > MAX_FRAME_PAYLOAD_SIZE {
                return Err(NetworkError::FrameTooLarge {
                    size: prepared.payload.len().saturating_add(SESSION_TAG_SIZE),
                    max: MAX_FRAME_PAYLOAD_SIZE,
                });
            }
            let encrypted = cipher.seal(prepared.message_type, &prepared.payload)?;
            let enc_frame = NetworkFrame::new(prepared.message_type, encrypted)?;
            send_frame_to(&mut self.stream, &enc_frame).await
        } else {
            send_frame_to(&mut self.stream, &prepared).await
        }
    }

    /// Recibe un marco de red completo desde el socket TCP, verificando bytes mágicos y suma de comprobación.
    /// Aplica un timeout estricto de lectura (15 segundos) para prevenir ataques Slowloris y agotamiento de descriptores.
    pub async fn recv_frame(&mut self) -> Result<NetworkFrame, NetworkError> {
        self.recv_frame_with_limit(MAX_FRAME_PAYLOAD_SIZE).await
    }

    /// Recibe un marco de red completo aplicando un límite estricto `max_payload_size` tanto en lectura
    /// como tras la descompresión zstd (AUD16-M01).
    pub async fn recv_frame_with_limit(
        &mut self,
        max_payload_size: usize,
    ) -> Result<NetworkFrame, NetworkError> {
        let wire_limit = if self.rx_cipher.is_some() {
            max_payload_size.saturating_add(SESSION_TAG_SIZE)
        } else {
            max_payload_size
        };
        let mut frame = tokio::time::timeout(
            Duration::from_secs(15),
            recv_frame_from_with_limit(&mut self.stream, wire_limit),
        )
        .await
        .map_err(|_| NetworkError::Timeout)??;
        if let Some(ref mut cipher) = self.rx_cipher {
            frame.payload = cipher.open(frame.message_type, &frame.payload)?;
        }
        frame.decompress_with_limit(max_payload_size)?;
        Ok(frame)
    }

    /// Serializa y transmite un `NetworkMessage` de alto nivel.
    pub async fn send_message(&mut self, msg: &NetworkMessage) -> Result<(), NetworkError> {
        let payload = MessageCodec::encode(msg);
        let msg_type = msg.message_type() as u8;
        let frame = NetworkFrame::new(msg_type, payload)?;
        self.send_frame(&frame).await
    }

    /// Recibe y decodifica un `NetworkMessage` de alto nivel desde el socket.
    pub async fn recv_message(&mut self) -> Result<NetworkMessage, NetworkError> {
        self.recv_message_with_limit(MAX_FRAME_PAYLOAD_SIZE).await
    }

    /// Recibe y decodifica un `NetworkMessage` aplicando `max_payload_size` antes de asignar RAM
    /// y tras la descompresión zstd (AUD16-M01).
    pub async fn recv_message_with_limit(
        &mut self,
        max_payload_size: usize,
    ) -> Result<NetworkMessage, NetworkError> {
        let frame = self.recv_frame_with_limit(max_payload_size).await?;
        let msg_type = MessageType::try_from(frame.message_type)?;
        MessageCodec::decode(msg_type, &frame.payload)
    }
}

#[cfg(test)]
mod aud9_connection_tests {
    use super::*;

    #[tokio::test]
    async fn test_aud9_m03_mlkem_rejects_oversized_frame_pre_auth() {
        // Construir cabecera válida declarando 1 MiB (> 1568 B de ML-KEM-1024) sin enviar payload
        let oversized_frame = NetworkFrame::new(0x07, vec![0xAAu8; 64 * 1024]).unwrap();
        let raw = oversized_frame.serialize();
        let mut cursor = std::io::Cursor::new(raw);
        let res = recv_frame_from_with_limit(&mut cursor, 1568).await;
        assert!(
            matches!(res, Err(NetworkError::FrameTooLarge { size: 65536, max: 1568 })),
            "AUD9-M03: Frame ML-KEM > 1568 B debe rechazarse antes de leer/asignar payload, recibido: {:?}",
            res
        );
    }
}
