//! Cliente del protocolo de control de Tor (Tor Control Protocol v1) para gestión
//! automática de servicios ocultos v3 (Hidden Services) sobre el puerto 9051.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::error::NetworkError;

pub const DEFAULT_TOR_CONTROL_PORT: &str = "127.0.0.1:9051";
pub const TOR_BROWSER_CONTROL_PORT: &str = "127.0.0.1:9151";

/// Información del servicio oculto Tor v3 creado o restaurado.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// utilizando la cookie de autenticación detectada.
    pub async fn setup_hidden_service_auto(
        saved_key: Option<&str>,
        virtual_port: u16,
        local_target: SocketAddr,
    ) -> Result<OnionServiceInfo, NetworkError> {
        let cookie_path = Self::find_default_cookie_path();

        if let Ok(custom_addr) = std::env::var("TOR_CONTROL_ADDR") {
            return Self::setup_hidden_service(&custom_addr, cookie_path.as_deref(), saved_key, virtual_port, local_target).await;
        }

        // Probar Tor Browser (9151) primero y luego Daemon del sistema (9051)
        let endpoints = [TOR_BROWSER_CONTROL_PORT, DEFAULT_TOR_CONTROL_PORT];
        let mut last_err = NetworkError::ConnectionFailed("No se encontró ningún puerto de control de Tor activo".into());

        for addr in &endpoints {
            match Self::setup_hidden_service(addr, cookie_path.as_deref(), saved_key, virtual_port, local_target).await {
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
        let stream = TcpStream::connect(control_addr).await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("No se pudo conectar al puerto de control de Tor ({}): {}", control_addr, e))
        })?;

        let mut reader = BufReader::new(stream);

        // Si no se proporcionó cookie explícita, intentar autodetectarla
        let resolved_cookie = cookie_path.map(PathBuf::from).or_else(Self::find_default_cookie_path);

        // 1. Autenticación en el puerto de control
        Self::authenticate(&mut reader, resolved_cookie.as_deref()).await?;

        // 2. Provisión o restauración de Onion Service v3
        let info = Self::add_onion(&mut reader, saved_key, virtual_port, local_target).await?;

        Ok(info)
    }

    /// Autentica con el daemon Tor. Si hay una cookie de seguridad (`control_auth_cookie`)
    /// disponible (ej. Tor Browser o daemon seguro), la utiliza primero.
    /// Si no hay cookie o falla, intenta autenticación nula (`AUTHENTICATE ""`).
    pub async fn authenticate(
        reader: &mut BufReader<TcpStream>,
        cookie_path: Option<&Path>,
    ) -> Result<(), NetworkError> {
        // 1. Probar autenticación por cookie primero si existe el archivo
        if let Some(path) = cookie_path {
            if path.exists() {
                if let Ok(cookie_bytes) = tokio::fs::read(path).await {
                    let hex_cookie = hex_encode(&cookie_bytes);
                    let cmd = format!("AUTHENTICATE {}\r\n", hex_cookie);

                    reader.write_all(cmd.as_bytes()).await.map_err(|e| {
                        NetworkError::ConnectionFailed(format!("Error al enviar AUTHENTICATE con cookie: {}", e))
                    })?;
                    reader.flush().await.map_err(|e| {
                        NetworkError::ConnectionFailed(format!("Error al vaciar socket: {}", e))
                    })?;

                    let mut line = String::new();
                    reader.read_line(&mut line).await.map_err(|e| {
                        NetworkError::ConnectionFailed(format!("Error al leer respuesta de autenticación por cookie: {}", e))
                    })?;

                    if line.starts_with("250") {
                        return Ok(());
                    }
                }
            }
        }

        // 2. Intentar autenticación nula si no hay cookie disponible
        reader.write_all(b"AUTHENTICATE \"\"\r\n").await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error al enviar AUTHENTICATE: {}", e))
        })?;
        reader.flush().await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error al vaciar socket: {}", e))
        })?;

        let mut line = String::new();
        reader.read_line(&mut line).await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Error al leer respuesta de autenticación: {}", e))
        })?;

        if line.starts_with("250") {
            return Ok(());
        }

        Err(NetworkError::ConnectionFailed(format!(
            "Tor rechazó la autenticación en el puerto de control: {}",
            line.trim()
        )))
    }

    /// Envía el comando ADD_ONION para crear o restaurar un servicio oculto v3.
    pub async fn add_onion(
        reader: &mut BufReader<TcpStream>,
        saved_key: Option<&str>,
        virtual_port: u16,
        local_target: SocketAddr,
    ) -> Result<OnionServiceInfo, NetworkError> {
        let key_spec = saved_key.unwrap_or("NEW:ED25519-V3");

        // Si la IP objetivo es 0.0.0.0 o unspecified, Tor requiere redirigir a localhost 127.0.0.1
        let target_addr = if local_target.ip().is_unspecified() {
            SocketAddr::from(([127, 0, 0, 1], local_target.port()))
        } else {
            local_target
        };

        let cmd = format!(
            "ADD_ONION {} Port={},{}\r\n",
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
        let success;

        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.map_err(|e| {
                NetworkError::ConnectionFailed(format!("Error al leer respuesta ADD_ONION: {}", e))
            })?;

            if n == 0 {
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
            } else if trimmed.starts_with("5") {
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
