//! Conexión TCP enmarcada asíncrona para transporte seguro de mensajes ROTS.

use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::codec::frame::{NetworkFrame, FRAME_HEADER_SIZE};
use crate::error::NetworkError;
use crate::message::codec::MessageCodec;
use crate::message::types::{MessageType, NetworkMessage};

/// Envuelve un stream TCP aplicando la delimitación y validación estricta de marcos binarios.
pub struct FramedConnection {
    stream: TcpStream,
    peer_addr: SocketAddr,
}

impl FramedConnection {
    /// Inicializa una conexión enmarcada a partir de un `TcpStream` establecido.
    pub fn new(stream: TcpStream, peer_addr: SocketAddr) -> Self {
        Self { stream, peer_addr }
    }

    /// Retorna la dirección del peer conectado.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Envía un marco de red binario completo a través del socket TCP.
    pub async fn send_frame(&mut self, frame: &NetworkFrame) -> Result<(), NetworkError> {
        let serialized = frame.serialize();
        self.stream.write_all(&serialized).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Recibe un marco de red completo desde el socket TCP, verificando bytes mágicos y suma de comprobación.
    pub async fn recv_frame(&mut self) -> Result<NetworkFrame, NetworkError> {
        let mut header_buf = [0u8; FRAME_HEADER_SIZE];
        self.stream.read_exact(&mut header_buf).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                NetworkError::ConnectionClosed
            } else {
                NetworkError::Io(e)
            }
        })?;

        let (msg_type, payload_len, expected_checksum) = NetworkFrame::decode_header(&header_buf)?;

        let mut payload_buf = vec![0u8; payload_len as usize];
        self.stream
            .read_exact(&mut payload_buf)
            .await
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    NetworkError::ConnectionClosed
                } else {
                    NetworkError::Io(e)
                }
            })?;

        let frame = NetworkFrame {
            message_type: msg_type,
            payload: payload_buf,
        };

        frame.verify_payload(&expected_checksum)?;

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
