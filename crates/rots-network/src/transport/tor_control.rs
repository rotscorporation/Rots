//! Cliente del protocolo de control de Tor (Tor Control Protocol v1) para gestión
//! automática de servicios ocultos v3 (Hidden Services) sobre el puerto 9051.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use zeroize::Zeroize;

use crate::error::NetworkError;

const TOR_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TOR_LINE_LEN: usize = 8_192;

async fn read_tor_line_bounded(
    reader: &mut BufReader<TcpStream>,
) -> Result<String, NetworkError> {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    tokio::time::timeout(TOR_CONTROL_TIMEOUT, async {
        loop {
            let n = tokio::io::AsyncReadExt::read(reader, &mut byte)
                .await
                .map_err(|e| NetworkError::ConnectionFailed(format!("Error leyendo TorControl: {e}")))?;
            if n == 0 {
                break;
            }
            raw.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
            if raw.len() >= MAX_TOR_LINE_LEN {
                return Err(NetworkError::ConnectionFailed(
                    "Línea de respuesta de TorControl excede límite de seguridad".into(),
                ));
            }
        }
        Ok::<(), NetworkError>(())
    })
    .await
    .map_err(|_| NetworkError::Timeout)??;
    String::from_utf8(raw)
        .map_err(|_| NetworkError::ConnectionFailed("UTF-8 inválido en TorControl".into()))
}

const SAFECOOKIE_SERVER_KEY: &[u8] = b"Tor safe cookie authentication server-to-controller hash";
const SAFECOOKIE_CLIENT_KEY: &[u8] = b"Tor safe cookie authentication controller-to-server hash";

/// Resultado de `PROTOCOLINFO 1` devuelto por el puerto de control de Tor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TorProtocolInfo {
    pub methods: Vec<String>,
    pub cookie_file: Option<PathBuf>,
}

pub const DEFAULT_TOR_CONTROL_PORT: &str = "127.0.0.1:9051";
pub const TOR_BROWSER_CONTROL_PORT: &str = "127.0.0.1:9151";

/// Información del servicio oculto Tor v3 creado o restaurado.
#[derive(Clone, PartialEq, Eq)]
pub struct OnionServiceInfo {
    /// Nombre de dominio onion (ej. "xyz...onion").
    pub onion_address: String,
    /// Clave privada (ej. "ED25519-V3:...") para reutilizar entre reinicios.
    pub private_key: String,
    /// Puerto virtual expuesto (típicamente 9001).
    pub virtual_port: u16,
    /// Destino local hacia donde Tor reenvía el tráfico (ej. 127.0.0.1:9001).
    pub local_target: SocketAddr,
}

impl core::fmt::Debug for OnionServiceInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OnionServiceInfo")
            .field("onion_address", &self.onion_address)
            .field("private_key", &"[REDACTED]")
            .field("virtual_port", &self.virtual_port)
            .field("local_target", &self.local_target)
            .finish()
    }
}

impl Drop for OnionServiceInfo {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

/// Cliente de control de Tor para provisión autónoma de servicios ocultos v3.
pub struct TorControlClient;

impl TorControlClient {
    /// Busca automáticamente la ubicación de la cookie de autenticación de Tor
    /// (Tor Browser en Escritorio/OneDrive/AppData, y daemons Tor estándar).
    pub fn find_default_cookie_path() -> Option<PathBuf> {
        if let Ok(path_str) = std::env::var("TOR_CONTROL_COOKIE") {
            let p = PathBuf::from(path_str);
            if p.exists() {
                return Some(p);
            }
        }

        let mut candidates = Vec::new();

        if let Ok(userprofile) = std::env::var("USERPROFILE") {
            let base = PathBuf::from(userprofile);
            candidates.push(base.join("Desktop").join("Tor Browser").join("Browser").join("TorBrowser").join("Data").join("Tor").join("control_auth_cookie"));
            candidates.push(base.join("OneDrive").join("Desktop").join("Tor Browser").join("Browser").join("TorBrowser").join("Data").join("Tor").join("control_auth_cookie"));
        }

        if let Ok(localappdata) = std::env::var("LOCALAPPDATA") {
            let base = PathBuf::from(localappdata);
            candidates.push(base.join("Tor Browser").join("Browser").join("TorBrowser").join("Data").join("Tor").join("control_auth_cookie"));
        }

        if let Ok(appdata) = std::env::var("APPDATA") {
            let base = PathBuf::from(appdata);
            candidates.push(base.join("tor").join("control_auth_cookie"));
        }

        if let Ok(home) = std::env::var("HOME") {
            let base = PathBuf::from(home);
            candidates.push(base.join(".local/share/torbrowser/tbb/x86_64/tor-browser/Browser/TorBrowser/Data/Tor/control_auth_cookie"));
            candidates.push(base.join(".tor/control_auth_cookie"));
            candidates.push(base.join("Library/Application Support/TorBrowser-Data/Tor/control_auth_cookie"));
        }

        candidates.push(PathBuf::from("/var/run/tor/control.authcookie"));
        candidates.push(PathBuf::from("/run/tor/control.authcookie"));

        candidates.into_iter().find(|p| p.exists())
    }

    /// Intenta automáticamente provisionar un servicio oculto Tor v3 probando primero
    /// los puertos de control conocidos (9151 para Tor Browser y 9051 para Tor Daemon estándar)
    /// utilizando `PROTOCOLINFO` (`SAFECOOKIE`/`COOKIE`/`HASHEDPASSWORD`/`NULL`).
    pub async fn setup_hidden_service_auto(
        saved_key: Option<&str>,
        virtual_port: u16,
        local_target: SocketAddr,
    ) -> Result<OnionServiceInfo, NetworkError> {
        Self::setup_hidden_service_auto_with_password(saved_key, virtual_port, local_target, None).await
    }

    /// Variante de `setup_hidden_service_auto` que acepta contraseña explícita para `HashedControlPassword`.
    pub async fn setup_hidden_service_auto_with_password(
        saved_key: Option<&str>,
        virtual_port: u16,
        local_target: SocketAddr,
        control_password: Option<&str>,
    ) -> Result<OnionServiceInfo, NetworkError> {
        let explicit_cookie = std::env::var("TOR_CONTROL_COOKIE")
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.exists());

        if let Ok(custom_addr) = std::env::var("TOR_CONTROL_ADDR") {
            return Self::setup_hidden_service_with_options(
                &custom_addr,
                explicit_cookie.as_deref(),
                control_password,
                saved_key,
                virtual_port,
                local_target,
            )
            .await;
        }

        // Probar Tor Browser (9151) primero y luego Daemon del sistema (9051)
        let endpoints = [TOR_BROWSER_CONTROL_PORT, DEFAULT_TOR_CONTROL_PORT];
        let mut last_err = NetworkError::ConnectionFailed("No se encontró ningún puerto de control de Tor activo".into());

        for addr in &endpoints {
            match Self::setup_hidden_service_with_options(
                addr,
                explicit_cookie.as_deref(),
                control_password,
                saved_key,
                virtual_port,
                local_target,
            )
            .await
            {
                Ok(info) => return Ok(info),
                Err(e) => {
                    last_err = e;
                }
            }
        }

        Err(last_err)
    }

    /// Intenta conectar, autenticarse y provisionar un servicio oculto v3 en Tor.
    /// Si `saved_key` está presente, restaura la misma dirección `.onion`; si no, crea una nueva.
    pub async fn setup_hidden_service(
        control_addr: &str,
        cookie_path: Option<&Path>,
        saved_key: Option<&str>,
        virtual_port: u16,
        local_target: SocketAddr,
    ) -> Result<OnionServiceInfo, NetworkError> {
        Self::setup_hidden_service_with_options(
            control_addr,
            cookie_path,
            None,
            saved_key,
            virtual_port,
            local_target,
        )
        .await
    }

    /// Conecta al puerto de control, negocia autenticación vía `PROTOCOLINFO 1` y provisiona el servicio oculto v3.
    pub async fn setup_hidden_service_with_options(
        control_addr: &str,
        cookie_path: Option<&Path>,
        control_password: Option<&str>,
        saved_key: Option<&str>,
        virtual_port: u16,
        local_target: SocketAddr,
    ) -> Result<OnionServiceInfo, NetworkError> {
        let stream = tokio::time::timeout(TOR_CONTROL_TIMEOUT, TcpStream::connect(control_addr))
            .await
            .map_err(|_| NetworkError::Timeout)?
            .map_err(|e| {
                NetworkError::ConnectionFailed(format!(
                    "No se pudo conectar al puerto de control de Tor ({}): {}",
                    control_addr, e
                ))
            })?;

        let mut reader = BufReader::new(stream);

        // 1. Autenticación en el puerto de control (SAFECOOKIE -> COOKIE -> HASHEDPASSWORD -> NULL)
        // Nota: no pre-resolver `find_default_cookie_path()` aquí para que `authenticate_with_password`
        // priorice el `COOKIEFILE` vivo reportado por `PROTOCOLINFO 1` del daemon Tor conectado.
        Self::authenticate_with_password(&mut reader, cookie_path, control_password).await?;

        // 2. Provisión o restauración de Onion Service v3
        let info = Self::add_onion(&mut reader, saved_key, virtual_port, local_target).await?;

        Ok(info)
    }

    /// Consulta `PROTOCOLINFO 1` al puerto de control para descubrir métodos soportados y `COOKIEFILE`.
    pub async fn query_protocol_info(reader: &mut BufReader<TcpStream>) -> Result<TorProtocolInfo, NetworkError> {
        reader.write_all(b"PROTOCOLINFO 1\r\n").await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error al enviar PROTOCOLINFO: {}", e))
        })?;
        reader.flush().await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error al vaciar socket PROTOCOLINFO: {}", e))
        })?;

        let mut lines = Vec::new();
        loop {
            let line = read_tor_line_bounded(reader).await?;
            if line.is_empty() {
                return Err(NetworkError::ConnectionFailed("Conexión cerrada durante PROTOCOLINFO".into()));
            }
            let trimmed = line.trim();
            if trimmed == "250 OK" {
                break;
            }
            if trimmed.starts_with('4') || trimmed.starts_with('5') {
                return Err(NetworkError::ConnectionFailed(format!("PROTOCOLINFO rechazado: {}", trimmed)));
            }
            if lines.len() >= 128 {
                return Err(NetworkError::ConnectionFailed("Demasiadas líneas en PROTOCOLINFO".into()));
            }
            lines.push(trimmed.to_string());
        }

        Ok(Self::parse_protocol_info_lines(&lines))
    }

    /// Parsea líneas de respuesta `250-AUTH ...` de `PROTOCOLINFO 1`.
    pub fn parse_protocol_info_lines(lines: &[String]) -> TorProtocolInfo {
        let mut info = TorProtocolInfo::default();
        for line in lines {
            if let Some(rest) = line.strip_prefix("250-AUTH ") {
                if let Some(methods_idx) = rest.find("METHODS=") {
                    let after = &rest[methods_idx + 8..];
                    let methods_part = after.split_whitespace().next().unwrap_or("");
                    for m in methods_part.split(',') {
                        let m_clean = m.trim().to_ascii_uppercase();
                        if !m_clean.is_empty() && !info.methods.contains(&m_clean) {
                            info.methods.push(m_clean);
                        }
                    }
                }
                if let Some(cookie_idx) = rest.find("COOKIEFILE=\"") {
                    let after = &rest[cookie_idx + 12..];
                    if let Some(end_quote) = after.find('"') {
                        let path_raw = unescape_tor_quoted(&after[..end_quote]);
                        if !path_raw.is_empty() {
                            info.cookie_file = Some(PathBuf::from(path_raw));
                        }
                    }
                }
            }
        }
        info
    }

    /// Autentica con el daemon Tor usando `PROTOCOLINFO 1` (`SAFECOOKIE`, `COOKIE`, `HASHEDPASSWORD`, `NULL`).
    pub async fn authenticate(
        reader: &mut BufReader<TcpStream>,
        cookie_path: Option<&Path>,
    ) -> Result<(), NetworkError> {
        Self::authenticate_with_password(reader, cookie_path, None).await
    }

    /// Lee un archivo de cookie Tor de forma estricta: exige archivo regular (no symlink) y exactamente 32 bytes
    /// (impide exfiltración de archivos arbitrarios vía `COOKIEFILE` malicioso).
    async fn read_tor_cookie_strict(path: &Path) -> Result<[u8; 32], NetworkError> {
        let meta = tokio::fs::symlink_metadata(path).await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error inspeccionando cookie Tor: {}", e))
        })?;
        if !meta.file_type().is_file() || meta.len() != 32 {
            return Err(NetworkError::ConnectionFailed(
                "Archivo de cookie Tor inválido (debe ser archivo regular de exactamente 32 bytes)".into(),
            ));
        }
        let bytes = tokio::fs::read(path).await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error leyendo cookie Tor: {}", e))
        })?;
        bytes.try_into().map_err(|_| {
            NetworkError::ConnectionFailed("Longitud de cookie Tor distinta de 32 bytes".into())
        })
    }

    /// Autentica con el daemon Tor soportando cookie, safecookie y contraseña opcional.
    pub async fn authenticate_with_password(
        reader: &mut BufReader<TcpStream>,
        cookie_path: Option<&Path>,
        control_password: Option<&str>,
    ) -> Result<(), NetworkError> {
        let proto_info = Self::query_protocol_info(reader).await.ok();

        // Priorizar cookie explícita (argumento / TOR_CONTROL_COOKIE). Si PROTOCOLINFO 1 reporta
        // `COOKIEFILE`, usar EXCLUSIVAMENTE esa ruta (nunca mezclarla con cookies de Tor Browser si aún está iniciando).
        let proto_cookie = proto_info
            .as_ref()
            .and_then(|p| p.cookie_file.clone())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| {
                        // AUD9-B08: Aceptar tanto `control_auth_cookie` (Windows/Tor Browser) como `control.authcookie` (Linux/systemd).
                        n.eq_ignore_ascii_case("control_auth_cookie")
                            || n.eq_ignore_ascii_case("control.authcookie")
                    })
                    .unwrap_or(false)
            });

        let effective_cookie = if let Some(explicit) = cookie_path.filter(|p| p.exists()) {
            Some(explicit.to_path_buf())
        } else if let Some(pc) = proto_cookie {
            if !pc.exists() {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            if pc.exists() {
                Some(pc)
            } else {
                None
            }
        } else {
            Self::find_default_cookie_path()
        };

        let methods: Vec<String> = proto_info
            .as_ref()
            .map(|p| p.methods.clone())
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| vec!["SAFECOOKIE".into(), "COOKIE".into(), "HASHEDPASSWORD".into(), "NULL".into()]);

        let env_pw = std::env::var("TOR_CONTROL_PASSWORD").ok();
        let password = control_password.or(env_pw.as_deref());

        // 1. SAFECOOKIE (preferido: demuestra posesión de la cookie sin transmitirla en claro)
        if methods.iter().any(|m| m == "SAFECOOKIE") {
            if let Some(ref path) = effective_cookie {
                if let Ok(cookie_bytes) = Self::read_tor_cookie_strict(path).await {
                    if Self::try_safecookie_auth(reader, &cookie_bytes).await.is_ok() {
                        return Ok(());
                    }
                }
            }
        }

        // 2. COOKIE directa (solo sobre archivo regular validado de 32 bytes)
        if methods.iter().any(|m| m == "COOKIE") {
            if let Some(ref path) = effective_cookie {
                if let Ok(cookie_bytes) = Self::read_tor_cookie_strict(path).await {
                    let hex_cookie = hex_encode(&cookie_bytes);
                    let cmd = format!("AUTHENTICATE {}\r\n", hex_cookie);
                    if Self::send_auth_cmd(reader, &cmd).await.is_ok() {
                        return Ok(());
                    }
                }
            }
        }

        // 3. HASHEDPASSWORD (rechazar inyección CRLF / caracteres de control)
        if methods.iter().any(|m| m == "HASHEDPASSWORD") {
            if let Some(pw) = password {
                if pw.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                    return Err(NetworkError::ConnectionFailed(
                        "control_password contiene caracteres CRLF/control prohibidos".into(),
                    ));
                }
                let escaped = pw.replace('\\', "\\\\").replace('"', "\\\"");
                let cmd = format!("AUTHENTICATE \"{}\"\r\n", escaped);
                if Self::send_auth_cmd(reader, &cmd).await.is_ok() {
                    return Ok(());
                }
            }
        }

        // 4. NULL
        if methods.iter().any(|m| m == "NULL") {
            if let Ok(()) = Self::send_auth_cmd(reader, "AUTHENTICATE \"\"\r\n").await {
                return Ok(());
            }
        }

        Err(NetworkError::ConnectionFailed(
            "Tor rechazó todos los métodos de autenticación en el puerto de control (SAFECOOKIE/COOKIE/HASHEDPASSWORD/NULL)".into(),
        ))
    }

    async fn send_auth_cmd(reader: &mut BufReader<TcpStream>, cmd: &str) -> Result<(), NetworkError> {
        reader.write_all(cmd.as_bytes()).await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error al enviar AUTHENTICATE: {}", e))
        })?;
        reader.flush().await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error al vaciar socket: {}", e))
        })?;

        let line = read_tor_line_bounded(reader).await?;

        if line.starts_with("250") {
            Ok(())
        } else {
            Err(NetworkError::ConnectionFailed(format!(
                "AUTHENTICATE rechazado: {}",
                line.trim()
            )))
        }
    }

    async fn try_safecookie_auth(
        reader: &mut BufReader<TcpStream>,
        cookie_bytes: &[u8],
    ) -> Result<(), NetworkError> {
        let mut client_nonce = [0u8; 32];
        OsRng.fill_bytes(&mut client_nonce);
        let challenge_cmd = format!("AUTHCHALLENGE SAFECOOKIE {}\r\n", hex_encode(&client_nonce));
        reader.write_all(challenge_cmd.as_bytes()).await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error enviando AUTHCHALLENGE: {}", e))
        })?;
        reader.flush().await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error vaciando AUTHCHALLENGE: {}", e))
        })?;

        let line = read_tor_line_bounded(reader).await?;

        let (server_hash, server_nonce) = Self::parse_authchallenge_line(&line)?;

        let mut msg = Vec::with_capacity(cookie_bytes.len() + 64);
        msg.extend_from_slice(cookie_bytes);
        msg.extend_from_slice(&client_nonce);
        msg.extend_from_slice(&server_nonce);

        let expected_server_hash = hmac_sha256(SAFECOOKIE_SERVER_KEY, &msg);
        if !constant_time_eq(&expected_server_hash, &server_hash) {
            return Err(NetworkError::ConnectionFailed(
                "SERVERHASH inválido en AUTHCHALLENGE SAFECOOKIE".into(),
            ));
        }

        let client_hash = hmac_sha256(SAFECOOKIE_CLIENT_KEY, &msg);
        let auth_cmd = format!("AUTHENTICATE {}\r\n", hex_encode(&client_hash));
        Self::send_auth_cmd(reader, &auth_cmd).await
    }

    /// Parsea una línea `250 AUTHCHALLENGE SERVERHASH=... SERVERNONCE=...`.
    pub fn parse_authchallenge_line(line: &str) -> Result<([u8; 32], [u8; 32]), NetworkError> {
        let trimmed = line.trim();
        if !trimmed.starts_with("250 AUTHCHALLENGE") {
            return Err(NetworkError::ConnectionFailed(format!(
                "Respuesta AUTHCHALLENGE inesperada: {}",
                trimmed
            )));
        }
        let mut server_hash = None;
        let mut server_nonce = None;
        for token in trimmed.split_whitespace() {
            if let Some(hex_val) = token.strip_prefix("SERVERHASH=") {
                let bytes = hex_decode_32(hex_val)?;
                server_hash = Some(bytes);
            } else if let Some(hex_val) = token.strip_prefix("SERVERNONCE=") {
                let bytes = hex_decode_32(hex_val)?;
                server_nonce = Some(bytes);
            }
        }
        match (server_hash, server_nonce) {
            (Some(h), Some(n)) => Ok((h, n)),
            _ => Err(NetworkError::ConnectionFailed("Faltan campos en respuesta AUTHCHALLENGE".into())),
        }
    }

    /// Envía el comando ADD_ONION para crear o restaurar un servicio oculto v3.
    pub async fn add_onion(
        reader: &mut BufReader<TcpStream>,
        saved_key: Option<&str>,
        virtual_port: u16,
        local_target: SocketAddr,
    ) -> Result<OnionServiceInfo, NetworkError> {
        let key_spec = match saved_key {
            Some(k) => {
                if k.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
                    return Err(NetworkError::ConnectionFailed(
                        "saved_key contiene caracteres de control o espacios prohibidos en ADD_ONION".into(),
                    ));
                }
                k
            }
            None => "NEW:ED25519-V3",
        };

        // Si la IP objetivo es 0.0.0.0 o unspecified, Tor requiere redirigir a localhost 127.0.0.1
        let target_addr = if local_target.ip().is_unspecified() {
            SocketAddr::from(([127, 0, 0, 1], local_target.port()))
        } else {
            local_target
        };

        // Flags=Detach evita que Tor destruya el servicio oculto al cerrarse esta conexión de control
        let cmd = format!(
            "ADD_ONION {} Flags=Detach Port={},{}\r\n",
            key_spec, virtual_port, target_addr
        );

        reader.write_all(cmd.as_bytes()).await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error al enviar ADD_ONION: {}", e))
        })?;
        reader.flush().await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error al vaciar comando ADD_ONION: {}", e))
        })?;

        let mut service_id = None;
        let mut private_key = None;
        const MAX_ADD_ONION_LINES: usize = 64;
        let mut lines_read = 0usize;
        let mut success = false;

        while lines_read < MAX_ADD_ONION_LINES {
            lines_read += 1;
            let line = read_tor_line_bounded(reader).await?;
            if line.is_empty() {
                return Err(NetworkError::ConnectionFailed("Conexión con puerto de control cerrada prematuramente".into()));
            }

            let trimmed = line.trim();
            if trimmed.starts_with("250-ServiceID=") {
                let id = trimmed.trim_start_matches("250-ServiceID=").to_string();
                service_id = Some(id);
            } else if trimmed.starts_with("250-PrivateKey=") {
                let key = trimmed.trim_start_matches("250-PrivateKey=").to_string();
                private_key = Some(key);
            } else if trimmed == "250 OK" {
                success = true;
                break;
            } else if trimmed.starts_with('4') || trimmed.starts_with('5') {
                return Err(NetworkError::ConnectionFailed(format!(
                    "Fallo al registrar Onion Service en Tor: {}",
                    trimmed
                )));
            }
        }

        if !success || service_id.is_none() {
            return Err(NetworkError::ConnectionFailed("Respuesta ADD_ONION incompleta o inválida".into()));
        }

        let sid = service_id.unwrap();
        let onion_address = if sid.ends_with(".onion") {
            sid
        } else {
            format!("{}.onion", sid)
        };

        let key = private_key.unwrap_or_else(|| saved_key.unwrap_or("").to_string());

        Ok(OnionServiceInfo {
            onion_address,
            private_key: key,
            virtual_port,
            local_target: target_addr,
        })
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn hex_decode_32(hex: &str) -> Result<[u8; 32], NetworkError> {
    let clean = hex.trim();
    if clean.len() != 64 || !clean.is_ascii() || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(NetworkError::ConnectionFailed("Hex de 32 bytes inválido en TorControl".into()));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| NetworkError::ConnectionFailed("Byte hex inválido en TorControl".into()))?;
    }
    Ok(out)
}

fn unescape_tor_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut padded_key = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        padded_key[..32].copy_from_slice(&digest);
    } else {
        padded_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= padded_key[i];
        opad[i] ^= padded_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hmac_sha256_rfc4231_vector() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn test_parse_protocol_info_and_authchallenge() {
        let lines = vec![
            "250-PROTOCOLINFO 1".to_string(),
            "250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"C:\\\\Users\\\\tor\\\\control_auth_cookie\"".to_string(),
            "250-VERSION Tor=\"0.4.8.10\"".to_string(),
        ];
        let info = TorControlClient::parse_protocol_info_lines(&lines);
        assert_eq!(info.methods, vec!["COOKIE", "SAFECOOKIE"]);
        assert_eq!(
            info.cookie_file,
            Some(PathBuf::from("C:\\Users\\tor\\control_auth_cookie"))
        );

        let challenge = format!(
            "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
            "aa".repeat(32),
            "bb".repeat(32)
        );
        let (h, n) = TorControlClient::parse_authchallenge_line(&challenge).unwrap();
        assert_eq!(h, [0xaa; 32]);
        assert_eq!(n, [0xbb; 32]);
    }
}
