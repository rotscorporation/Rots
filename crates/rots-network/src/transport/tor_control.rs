//! Cliente del protocolo de control de Tor (Tor Control Protocol v1) para gestión
//! automática de servicios ocultos v3 (Hidden Services) sobre el puerto 9051.

use std::net::SocketAddr;
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::error::NetworkError;

pub const DEFAULT_TOR_CONTROL_PORT: &str = "127.0.0.1:9051";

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

        // 1. Autenticación en el puerto de control
        Self::authenticate(&mut reader, cookie_path).await?;

        // 2. Provisión o restauración de Onion Service v3
        let info = Self::add_onion(&mut reader, saved_key, virtual_port, local_target).await?;

        Ok(info)
    }

    /// Autentica con el daemon Tor. Soporta autenticación nula (por defecto en local)
    /// y autenticación por cookie de seguridad (`control_auth_cookie`).
    pub async fn authenticate(
        reader: &mut BufReader<TcpStream>,
        cookie_path: Option<&Path>,
    ) -> Result<(), NetworkError> {
        // Intentar autenticación nula primero: AUTHENTICATE ""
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

        // Si se requiere cookie y se proporcionó una ruta válida
        if let Some(path) = cookie_path {
            if path.exists() {
                let cookie_bytes = tokio::fs::read(path).await.map_err(|e| {
                    NetworkError::ConnectionFailed(format!("Error al leer cookie de Tor en {}: {}", path.display(), e))
                })?;

                let hex_cookie = hex_encode(&cookie_bytes);
                let cmd = format!("AUTHENTICATE {}\r\n", hex_cookie);

                reader.write_all(cmd.as_bytes()).await.map_err(|e| {
                    NetworkError::ConnectionFailed(format!("Error al enviar AUTHENTICATE con cookie: {}", e))
                })?;
                reader.flush().await.map_err(|e| {
                    NetworkError::ConnectionFailed(format!("Error al vaciar socket: {}", e))
                })?;

                line.clear();
                reader.read_line(&mut line).await.map_err(|e| {
                    NetworkError::ConnectionFailed(format!("Error al leer respuesta de autenticación por cookie: {}", e))
                })?;

                if line.starts_with("250") {
                    return Ok(());
                }
            }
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
        let cmd = format!(
            "ADD_ONION {} Port={},{}\r\n",
            key_spec, virtual_port, local_target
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
            local_target,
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
