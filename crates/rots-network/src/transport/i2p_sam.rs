//! Cliente nativo del protocolo SAMv3 para I2Pd (`127.0.0.1:7656`).
//!
//! Permite operar nodos ROTS anónimos detrás de routers domésticos/NAT sin contratar VPS ni abrir puertos:
//! - Negocia `HELLO VERSION MIN=3.1 MAX=3.1`
//! - Genera y persiste identidades Ed25519 I2P (`DEST GENERATE SIGNATURE_TYPE=7`) con dirección `.b32.i2p`
//! - Mantiene la sesión de streaming (`SESSION CREATE STYLE=STREAM`)
//! - Acepta conexiones entrantes (`STREAM ACCEPT`) y establece salientes (`STREAM CONNECT`) sobre `TcpStream`
//!   listos para ejecutar encima el handshake post-cuántico `ML-KEM-1024` de `FramedConnection`.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroize;

use crate::error::NetworkError;

/// Dirección por defecto del puente SAMv3 de `i2pd`.
pub const DEFAULT_I2P_SAM_ADDR: &str = "127.0.0.1:7656";

/// Timeout máximo para operaciones SAMv3 sobre túneles I2P.
pub const I2P_CONNECT_TIMEOUT: Duration = Duration::from_secs(45);

/// Límite máximo de longitud de una línea de respuesta SAMv3 (protección anti-OOM).
const MAX_SAM_LINE_LEN: usize = 16_384;

/// Información de identidad del servicio I2P local.
#[derive(Clone, PartialEq, Eq)]
pub struct I2pServiceInfo {
    /// Dirección canónica de 52 caracteres en base32 con sufijo `.b32.i2p`.
    pub b32_address: String,
    /// Destino público completo en formato Base64 I2P (`A-Za-z0-9-~`).
    pub destination_b64: String,
    /// Clave privada del destino en formato Base64 I2P (persistida en disco).
    pub private_key_b64: String,
}

impl core::fmt::Debug for I2pServiceInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("I2pServiceInfo")
            .field("b32_address", &self.b32_address)
            .field("destination_b64", &self.destination_b64)
            .field("private_key_b64", &"[REDACTED]")
            .finish()
    }
}

impl Drop for I2pServiceInfo {
    fn drop(&mut self) {
        self.private_key_b64.zeroize();
    }
}

fn validate_sam_token(value: &str, field_name: &str) -> Result<(), NetworkError> {
    if value.is_empty()
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(NetworkError::InvalidAddress(format!(
            "{field_name} contiene caracteres vacíos, espacios o de control prohibidos en SAMv3"
        )));
    }
    Ok(())
}

/// Sesión SAMv3 activa contra un daemon local `i2pd`.
///
/// En el protocolo SAMv3, la sesión I2P (`SESSION CREATE`) permanece activa exactamente mientras
/// `_control_stream` se mantenga abierto.
pub struct I2pSamSession {
    sam_addr: String,
    session_id: String,
    info: I2pServiceInfo,
    _control_stream: TcpStream,
}

impl I2pSamSession {
    /// Conecta con el puente SAMv3 de `i2pd`, carga o genera la identidad persistente en `key_file`
    /// y crea una sesión de streaming (`STYLE=STREAM`) lista para `accept_stream` / `connect_stream`.
    pub async fn connect_and_create<P: AsRef<Path>>(
        sam_addr: &str,
        session_id: &str,
        key_file: Option<P>,
    ) -> Result<Self, NetworkError> {
        validate_sam_token(session_id, "session_id")?;

        let mut control = tokio::time::timeout(I2P_CONNECT_TIMEOUT, TcpStream::connect(sam_addr))
            .await
            .map_err(|_| {
                NetworkError::ConnectionFailed(format!("Timeout conectando a I2Pd SAMv3 en {sam_addr}"))
            })?
            .map_err(|e| {
                NetworkError::ConnectionFailed(format!("No se pudo conectar a I2Pd SAMv3 ({sam_addr}): {e}"))
            })?;

        tokio::time::timeout(I2P_CONNECT_TIMEOUT, Self::sam_hello(&mut control))
            .await
            .map_err(|_| NetworkError::Timeout)??;

        let (pub_b64, priv_b64) = if let Some(ref kf) = key_file {
            if kf.as_ref().exists() {
                Self::load_key_pair(kf.as_ref())?
            } else {
                let (pub_k, priv_k) = tokio::time::timeout(
                    I2P_CONNECT_TIMEOUT,
                    Self::dest_generate(&mut control),
                )
                .await
                .map_err(|_| NetworkError::Timeout)??;
                Self::save_key_pair(kf.as_ref(), &pub_k, &priv_k)?;
                (pub_k, priv_k)
            }
        } else {
            tokio::time::timeout(I2P_CONNECT_TIMEOUT, Self::dest_generate(&mut control))
                .await
                .map_err(|_| NetworkError::Timeout)??
        };

        validate_sam_token(&priv_b64, "DESTINATION")?;
        let b32_address = i2p_pub_b64_to_b32(&pub_b64)?;

        // AUD7-B05: Proteger el comando SAMv3 que contiene la clave privada I2P con Zeroizing
        let create_cmd = zeroize::Zeroizing::new(format!(
            "SESSION CREATE STYLE=STREAM ID={session_id} DESTINATION={priv_b64} inbound.quantity=3 outbound.quantity=3\n"
        ));
        let reply = tokio::time::timeout(
            I2P_CONNECT_TIMEOUT,
            Self::send_command_and_read_line(&mut control, &create_cmd),
        )
        .await
        .map_err(|_| {
            NetworkError::ConnectionFailed("Timeout en I2Pd SAMv3 SESSION CREATE".into())
        })??;
        let kv = parse_sam_reply_kv(&reply);
        if kv.get("RESULT").map(|s| s.as_str()) != Some("OK") {
            return Err(NetworkError::HandshakeFailed(format!(
                "I2Pd SAMv3 SESSION CREATE falló: {reply}"
            )));
        }

        Ok(Self {
            sam_addr: sam_addr.to_string(),
            session_id: session_id.to_string(),
            info: I2pServiceInfo {
                b32_address,
                destination_b64: pub_b64,
                private_key_b64: priv_b64,
            },
            _control_stream: control,
        })
    }

    /// Información de identidad del servicio I2P local (`.b32.i2p` y destino base64).
    pub fn info(&self) -> &I2pServiceInfo {
        &self.info
    }

    /// Identificador de sesión SAMv3.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Dirección del puente SAMv3 local.
    pub fn sam_addr(&self) -> &str {
        &self.sam_addr
    }

    /// Espera y acepta una nueva conexión entrante sobre la sesión I2P (`STREAM ACCEPT`).
    /// Devuelve el `TcpStream` listo para `FramedConnection` y la dirección `.b32.i2p` (o destino base64) del peer.
    pub async fn accept_stream(&self) -> Result<(TcpStream, String), NetworkError> {
        let mut stream = tokio::time::timeout(I2P_CONNECT_TIMEOUT, TcpStream::connect(&self.sam_addr))
            .await
            .map_err(|_| {
                NetworkError::ConnectionFailed("Timeout conectando a SAMv3 para STREAM ACCEPT".into())
            })?
            .map_err(|e| {
                NetworkError::ConnectionFailed(format!("Error conectando a SAMv3 para STREAM ACCEPT: {e}"))
            })?;

        tokio::time::timeout(I2P_CONNECT_TIMEOUT, Self::sam_hello(&mut stream))
            .await
            .map_err(|_| NetworkError::Timeout)??;
        let accept_cmd = format!("STREAM ACCEPT ID={} SILENT=false\n", self.session_id);
        let status_line = tokio::time::timeout(
            I2P_CONNECT_TIMEOUT,
            Self::send_command_and_read_line(&mut stream, &accept_cmd),
        )
        .await
        .map_err(|_| NetworkError::Timeout)??;
        let kv = parse_sam_reply_kv(&status_line);
        if kv.get("RESULT").map(|s| s.as_str()) != Some("OK") {
            return Err(NetworkError::ConnectionFailed(format!(
                "I2Pd SAMv3 STREAM ACCEPT falló: {status_line}"
            )));
        }

        // Con SILENT=false, la siguiente línea contiene el destino base64 del peer remoto entrante.
        // Sin timeout corto porque espera indefinidamente hasta recibir una conexión entrante.
        // Se lee byte a byte sin BufReader para no consumir bytes del handshake posterior del peer.
        let remote_line = Self::read_line_raw(&mut stream).await?;
        let remote_dest = remote_line
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if remote_dest.is_empty() {
            return Err(NetworkError::ConnectionFailed(
                "I2Pd SAMv3 STREAM ACCEPT devolvió destino remoto vacío".into(),
            ));
        }
        let remote_label = i2p_pub_b64_to_b32(&remote_dest).unwrap_or(remote_dest);
        Ok((stream, remote_label))
    }

    /// Establece una conexión saliente hacia un destino `.b32.i2p` o Base64 I2P vía `STREAM CONNECT`.
    pub async fn connect_stream(
        sam_addr: &str,
        session_id: &str,
        target_destination: &str,
    ) -> Result<TcpStream, NetworkError> {
        validate_sam_token(session_id, "session_id")?;
        validate_sam_token(target_destination, "target_destination")?;

        let mut stream = tokio::time::timeout(I2P_CONNECT_TIMEOUT, TcpStream::connect(sam_addr))
            .await
            .map_err(|_| {
                NetworkError::ConnectionFailed(format!("Timeout conectando a SAMv3 ({sam_addr})"))
            })?
            .map_err(|e| {
                NetworkError::ConnectionFailed(format!("No se pudo conectar a SAMv3 ({sam_addr}): {e}"))
            })?;

        tokio::time::timeout(I2P_CONNECT_TIMEOUT, Self::sam_hello(&mut stream))
            .await
            .map_err(|_| NetworkError::Timeout)??;

        // Si el destino es `.b32.i2p`, resolver primero con NAMING LOOKUP si SAM lo requiere;
        // SAMv3.1 en i2pd acepta directamente `.b32.i2p` en STREAM CONNECT, pero resolvemos para compatibilidad total.
        let resolved_dest = if target_destination.to_ascii_lowercase().ends_with(".b32.i2p") {
            let lookup_cmd = format!("NAMING LOOKUP NAME={target_destination}\n");
            let lookup_reply = tokio::time::timeout(
                I2P_CONNECT_TIMEOUT,
                Self::send_command_and_read_line(&mut stream, &lookup_cmd),
            )
            .await
            .map_err(|_| {
                NetworkError::ConnectionFailed(format!("Timeout en NAMING LOOKUP para {target_destination}"))
            })??;
            let kv = parse_sam_reply_kv(&lookup_reply);
            if kv.get("RESULT").map(|s| s.as_str()) == Some("OK") {
                kv.get("VALUE")
                    .cloned()
                    .unwrap_or_else(|| target_destination.to_string())
            } else {
                target_destination.to_string()
            }
        } else {
            target_destination.to_string()
        };

        validate_sam_token(&resolved_dest, "DESTINATION")?;
        let connect_cmd = format!(
            "STREAM CONNECT ID={session_id} DESTINATION={resolved_dest} SILENT=false\n"
        );
        let reply = tokio::time::timeout(
            I2P_CONNECT_TIMEOUT,
            Self::send_command_and_read_line(&mut stream, &connect_cmd),
        )
        .await
        .map_err(|_| {
            NetworkError::ConnectionFailed(format!(
                "Timeout en I2Pd STREAM CONNECT hacia {target_destination}"
            ))
        })??;

        let kv = parse_sam_reply_kv(&reply);
        if kv.get("RESULT").map(|s| s.as_str()) != Some("OK") {
            return Err(NetworkError::ConnectionFailed(format!(
                "I2Pd STREAM CONNECT rechazado hacia {target_destination}: {reply}"
            )));
        }

        Ok(stream)
    }

    async fn sam_hello(stream: &mut TcpStream) -> Result<(), NetworkError> {
        let reply = Self::send_command_and_read_line(stream, "HELLO VERSION MIN=3.1 MAX=3.1\n").await?;
        let kv = parse_sam_reply_kv(&reply);
        if kv.get("RESULT").map(|s| s.as_str()) != Some("OK") {
            return Err(NetworkError::HandshakeFailed(format!(
                "I2Pd SAMv3 HELLO rechazado: {reply}"
            )));
        }
        Ok(())
    }

    async fn dest_generate(stream: &mut TcpStream) -> Result<(String, String), NetworkError> {
        let reply = zeroize::Zeroizing::new(
            Self::send_command_and_read_line(stream, "DEST GENERATE SIGNATURE_TYPE=7\n").await?,
        );
        let mut kv = parse_sam_reply_kv(&reply);
        let pub_k = kv.remove("PUB").ok_or_else(|| {
            NetworkError::HandshakeFailed("Respuesta DEST GENERATE sin PUB".into())
        })?;
        let priv_k = kv.remove("PRIV").ok_or_else(|| {
            NetworkError::HandshakeFailed("Respuesta DEST GENERATE sin PRIV".into())
        })?;
        Ok((pub_k, priv_k))
    }

    async fn send_command_and_read_line(
        stream: &mut TcpStream,
        cmd: &str,
    ) -> Result<String, NetworkError> {
        stream.write_all(cmd.as_bytes()).await.map_err(NetworkError::Io)?;
        stream.flush().await.map_err(NetworkError::Io)?;
        Self::read_line_raw(stream).await
    }

    /// Lee exactamente una línea terminada en `\n` directamente del `TcpStream` sin `BufReader`,
    /// garantizando que ningún byte posterior (ej. handshake PQC ML-KEM-1024) quede retenido o se pierda.
    async fn read_line_raw(stream: &mut TcpStream) -> Result<String, NetworkError> {
        let mut line = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).await.map_err(NetworkError::Io)?;
            if n == 0 {
                if line.is_empty() {
                    return Err(NetworkError::ConnectionClosed);
                }
                break;
            }
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
            if line.len() >= MAX_SAM_LINE_LEN {
                return Err(NetworkError::ConnectionFailed(
                    "Línea de respuesta SAMv3 excede el límite de seguridad".into(),
                ));
            }
        }
        let s = String::from_utf8(line)
            .map_err(|e| NetworkError::Serialization(format!("Respuesta SAMv3 no UTF-8: {e}")))?;
        Ok(s.trim().to_string())
    }

    fn load_key_pair(path: &Path) -> Result<(String, String), NetworkError> {
        let content = zeroize::Zeroizing::new(
            std::fs::read_to_string(path).map_err(NetworkError::Io)?,
        );
        let mut pub_k = None;
        let mut priv_k = None;
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(v) = trimmed.strip_prefix("PUB=") {
                pub_k = Some(v.trim().to_string());
            } else if let Some(v) = trimmed.strip_prefix("PRIV=") {
                priv_k = Some(v.trim().to_string());
            }
        }
        match (pub_k, priv_k) {
            (Some(p), Some(s)) if !p.is_empty() && !s.is_empty() => Ok((p, s)),
            _ => Err(NetworkError::Serialization(format!(
                "Archivo de clave I2P inválido o corrupto: {}",
                path.display()
            ))),
        }
    }

    fn save_key_pair(path: &Path, pub_k: &str, priv_k: &str) -> Result<(), NetworkError> {
        use zeroize::Zeroizing;

        let payload = Zeroizing::new(format!("PUB={pub_k}\nPRIV={priv_k}\n"));
        rots_storage::AtomicFile::write_atomic_restricted(path, payload.as_bytes())
            .map_err(|e| NetworkError::Serialization(format!("Error persistiendo clave I2P: {e}")))
    }
}

/// Parsea los pares `CLAVE=VALOR` de una línea de respuesta SAMv3.
pub fn parse_sam_reply_kv(line: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for token in line.split_whitespace() {
        if let Some((k, v)) = token.split_once('=') {
            map.insert(k.to_string(), v.trim_matches('"').to_string());
        }
    }
    map
}

/// Decodifica una cadena Base64 en el alfabeto canónico de I2P (`A-Za-z0-9-~`) a bytes.
pub fn decode_i2p_base64(input: &str) -> Result<Vec<u8>, NetworkError> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;

    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val: u32 = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' => 62,
            b'~' => 63,
            _ => {
                return Err(NetworkError::Serialization(format!(
                    "Carácter inválido en Base64 I2P: '{}'",
                    b as char
                )))
            }
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

/// Codifica bytes en Base32 RFC 4648 en minúsculas sin padding (estándar `.b32.i2p`).
pub fn encode_base32_lower(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

/// Convierte un destino público I2P en Base64 (`PUB`) a su dirección canónica `<52 chars>.b32.i2p`.
pub fn i2p_pub_b64_to_b32(pub_b64: &str) -> Result<String, NetworkError> {
    let raw = decode_i2p_base64(pub_b64.trim())?;
    if raw.is_empty() {
        return Err(NetworkError::Serialization("Destino I2P vacío".into()));
    }
    let digest = Sha256::digest(&raw);
    let b32 = encode_base32_lower(&digest);
    Ok(format!("{b32}.b32.i2p"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_sam_reply_kv() {
        let kv = parse_sam_reply_kv("HELLO REPLY RESULT=OK VERSION=3.1");
        assert_eq!(kv.get("RESULT").map(String::as_str), Some("OK"));
        assert_eq!(kv.get("VERSION").map(String::as_str), Some("3.1"));

        let kv2 = parse_sam_reply_kv("DEST REPLY PUB=AAA~BBB- PRIV=CCC~DDD=");
        assert_eq!(kv2.get("PUB").map(String::as_str), Some("AAA~BBB-"));
        assert_eq!(kv2.get("PRIV").map(String::as_str), Some("CCC~DDD="));
    }

    #[test]
    fn test_i2p_b64_to_b32_produces_52_char_label() {
        // 32 bytes de ceros en Base64 I2P ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        let b32 = i2p_pub_b64_to_b32("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        assert!(b32.ends_with(".b32.i2p"));
        let label = b32.strip_suffix(".b32.i2p").unwrap();
        assert_eq!(label.len(), 52);
        assert!(label.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')));
    }

    #[tokio::test]
    async fn test_sam_connect_and_accept_preserve_immediate_payload() {
        use tokio::io::{AsyncBufReadExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let expected_payload = b"MLKEM1024-HANDSHAKE-PAYLOAD-BYTES";
        let remote_pub = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

        // Emulador mínimo de puente SAMv3 que envía el payload inmediatamente pegado tras el '\n'
        let server_task = tokio::spawn(async move {
            // 1. Control session
            let (ctrl_sock, _) = listener.accept().await.unwrap();
            let mut ctrl = BufReader::new(ctrl_sock);
            let mut line = String::new();
            ctrl.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("HELLO VERSION"));
            ctrl.get_mut()
                .write_all(b"HELLO REPLY RESULT=OK VERSION=3.1\n")
                .await
                .unwrap();

            line.clear();
            ctrl.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("DEST GENERATE"));
            ctrl.get_mut()
                .write_all(format!("DEST REPLY PUB={remote_pub} PRIV=PRIVKEYDATA=\n").as_bytes())
                .await
                .unwrap();

            line.clear();
            ctrl.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("SESSION CREATE"));
            ctrl.get_mut()
                .write_all(b"SESSION STATUS RESULT=OK DESTINATION=PRIVKEYDATA=\n")
                .await
                .unwrap();

            // 2. STREAM ACCEPT: envía OK + línea de destino remoto + payload inmediato en el mismo paquete
            let (accept_sock, _) = listener.accept().await.unwrap();
            let mut acc = BufReader::new(accept_sock);
            line.clear();
            acc.read_line(&mut line).await.unwrap();
            acc.get_mut()
                .write_all(b"HELLO REPLY RESULT=OK VERSION=3.1\n")
                .await
                .unwrap();
            line.clear();
            acc.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("STREAM ACCEPT"));
            let mut combined = Vec::new();
            combined.extend_from_slice(b"STREAM STATUS RESULT=OK\n");
            combined.extend_from_slice(format!("{remote_pub} FROM_PORT=0 TO_PORT=0\n").as_bytes());
            combined.extend_from_slice(expected_payload);
            acc.get_mut().write_all(&combined).await.unwrap();

            // 3. STREAM CONNECT: envía OK + payload inmediato en el mismo paquete
            let (conn_sock, _) = listener.accept().await.unwrap();
            let mut conn = BufReader::new(conn_sock);
            line.clear();
            conn.read_line(&mut line).await.unwrap();
            conn.get_mut()
                .write_all(b"HELLO REPLY RESULT=OK VERSION=3.1\n")
                .await
                .unwrap();
            line.clear();
            conn.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("STREAM CONNECT"));
            let mut combined2 = Vec::new();
            combined2.extend_from_slice(b"STREAM STATUS RESULT=OK\n");
            combined2.extend_from_slice(expected_payload);
            conn.get_mut().write_all(&combined2).await.unwrap();

            // Mantener ctrl abierto hasta finalizar el test
            drop(ctrl);
        });

        let session = I2pSamSession::connect_and_create(&addr, "rots_test", None::<&Path>)
            .await
            .unwrap();
        assert!(session.info().b32_address.ends_with(".b32.i2p"));

        let (mut accepted_stream, remote_b32) = session.accept_stream().await.unwrap();
        assert!(remote_b32.ends_with(".b32.i2p"));
        let mut buf = vec![0u8; expected_payload.len()];
        accepted_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, expected_payload);

        let mut out_stream = I2pSamSession::connect_stream(&addr, "rots_test", remote_pub)
            .await
            .unwrap();
        let mut buf2 = vec![0u8; expected_payload.len()];
        out_stream.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, expected_payload);

        server_task.await.unwrap();
    }
}
