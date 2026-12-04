//! Conexión TCP enmarcada asíncrona para transporte seguro de mensajes ROTS.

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

/// Lee y valida un marco de red desde cualquier lector asíncrono sin pánicos.
async fn recv_frame_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<NetworkFrame, NetworkError> {
    let mut header_buf = [0u8; FRAME_HEADER_SIZE];
    reader.read_exact(&mut header_buf).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            NetworkError::ConnectionClosed
        } else {
            NetworkError::Io(e)
        }
    })?;

    let (msg_type, payload_len, expected_checksum) = NetworkFrame::decode_header(&header_buf)?;

    // VULN-ROTS-013: Lectura incremental acotada contra Slowloris/OOM DoS.
    let total_len = payload_len as usize;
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
        Ok(frame)
    }

    pub async fn recv_message(&mut self) -> Result<NetworkMessage, NetworkError> {
        let frame = self.recv_frame().await?;
        let msg_type = MessageType::try_from(frame.message_type)?;
        MessageCodec::decode(msg_type, &frame.payload)
    }
}

/// Mitad de escritura de una conexión TCP enmarcada.
pub struct FramedWriter {
    writer: OwnedWriteHalf,
    peer_addr: SocketAddr,
    tx_cipher: Option<TxCipher>,
}

impl FramedWriter {
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn set_cipher(&mut self, cipher: TxCipher) {
        self.tx_cipher = Some(cipher);
    }

    pub async fn send_frame(&mut self, frame: &NetworkFrame) -> Result<(), NetworkError> {
        if let Some(ref mut cipher) = self.tx_cipher {
            if frame.payload.len().saturating_add(SESSION_TAG_SIZE) > MAX_FRAME_PAYLOAD_SIZE {
                return Err(NetworkError::FrameTooLarge {
                    size: frame.payload.len().saturating_add(SESSION_TAG_SIZE),
                    max: MAX_FRAME_PAYLOAD_SIZE,
                });
            }
            let encrypted = cipher.seal(frame.message_type, &frame.payload)?;
            let enc_frame = NetworkFrame::new(frame.message_type, encrypted)?;
            send_frame_to(&mut self.writer, &enc_frame).await
        } else {
            send_frame_to(&mut self.writer, frame).await
        }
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
        let resp_frame =
            tokio::time::timeout(Duration::from_secs(10), recv_frame_from(&mut self.stream))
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
        let init_frame =
            tokio::time::timeout(Duration::from_secs(10), recv_frame_from(&mut self.stream))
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
            },
            FramedWriter {
                writer,
                peer_addr: self.peer_addr,
                tx_cipher: self.tx_cipher,
            },
        )
    }

    /// Retorna la dirección del peer conectado.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Envía un marco de red binario completo a través del socket TCP.
    pub async fn send_frame(&mut self, frame: &NetworkFrame) -> Result<(), NetworkError> {
        if let Some(ref mut cipher) = self.tx_cipher {
            if frame.payload.len().saturating_add(SESSION_TAG_SIZE) > MAX_FRAME_PAYLOAD_SIZE {
                return Err(NetworkError::FrameTooLarge {
                    size: frame.payload.len().saturating_add(SESSION_TAG_SIZE),
                    max: MAX_FRAME_PAYLOAD_SIZE,
                });
            }
            let encrypted = cipher.seal(frame.message_type, &frame.payload)?;
            let enc_frame = NetworkFrame::new(frame.message_type, encrypted)?;
            send_frame_to(&mut self.stream, &enc_frame).await
        } else {
            send_frame_to(&mut self.stream, frame).await
        }
    }

    /// Recibe un marco de red completo desde el socket TCP, verificando bytes mágicos y suma de comprobación.
    /// Aplica un timeout estricto de lectura (15 segundos) para prevenir ataques Slowloris y agotamiento de descriptores.
    pub async fn recv_frame(&mut self) -> Result<NetworkFrame, NetworkError> {
        let mut frame =
            tokio::time::timeout(Duration::from_secs(15), recv_frame_from(&mut self.stream))
                .await
                .map_err(|_| NetworkError::Timeout)??;
        if let Some(ref mut cipher) = self.rx_cipher {
            frame.payload = cipher.open(frame.message_type, &frame.payload)?;
        }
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
        let frame = self.recv_frame().await?;
        let msg_type = MessageType::try_from(frame.message_type)?;
        MessageCodec::decode(msg_type, &frame.payload)
    }
}
