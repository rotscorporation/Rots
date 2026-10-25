//! Conector de red P2P con soporte para IP directa, resolución DNS y circuitos Tor Onion v3 (SOCKS5).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::NetworkError;

pub const DEFAULT_TOR_SOCKS_PROXY: &str = "127.0.0.1:9050";
pub const TOR_BROWSER_SOCKS_PROXY: &str = "127.0.0.1:9150";

/// Conector universal para nodos pares en la red P2P de ROTS.
pub struct PeerConnector;

impl PeerConnector {
    /// Conecta con un endpoint remoto que puede ser una IP:puerto ("192.168.1.1:9001"),
    /// un nombre de dominio ("nodo.rots.net:9001") o un servicio oculto Tor v3 ("xyz...onion:9001").
    pub async fn connect(endpoint: &str) -> Result<(TcpStream, SocketAddr), NetworkError> {
        let (host, port, is_onion) = Self::parse_endpoint(endpoint)?;

        if is_onion {
            let proxy_addr = Self::detect_tor_proxy().await?;
            let stream = Self::connect_socks5(proxy_addr, &host, port).await?;
            let virtual_addr = Self::derive_virtual_addr(&host, port);
            Ok((stream, virtual_addr))
        } else {
            // Intentar parsear directo como SocketAddr
            if let Ok(addr) = format!("{}:{}", host, port).parse::<SocketAddr>() {
                let stream = TcpStream::connect(addr)
                    .await
                    .map_err(|e| NetworkError::ConnectionFailed(e.to_string()))?;
                Ok((stream, addr))
            } else {
                // Resolución DNS para hostnames
                let lookup = tokio::net::lookup_host(format!("{}:{}", host, port))
                    .await
                    .map_err(|e| NetworkError::ConnectionFailed(format!("Error DNS en {}: {}", host, e)))?;

                for addr in lookup {
                    if let Ok(stream) = TcpStream::connect(addr).await {
                        return Ok((stream, addr));
                    }
                }
                Err(NetworkError::ConnectionFailed(format!(
                    "No se pudo conectar a ninguna dirección resuelta para {}:{}",
                    host, port
                )))
            }
        }
    }

    /// Parsea una cadena de endpoint en (host, puerto, es_onion).
    pub fn parse_endpoint(endpoint: &str) -> Result<(String, u16, bool), NetworkError> {
        let clean = endpoint
            .trim()
            .trim_start_matches("tcp://")
            .trim_start_matches("p2p://")
            .trim_end_matches('/');

        let is_onion = clean.contains(".onion");

        let (host, port) = if let Some((h, p)) = clean.rsplit_once(':') {
            let port_num = p
                .parse::<u16>()
                .map_err(|e| NetworkError::InvalidAddress(format!("Puerto inválido '{}': {}", p, e)))?;
            (h.to_string(), port_num)
        } else {
            (clean.to_string(), 9001)
        };

        if host.is_empty() {
            return Err(NetworkError::InvalidAddress("Host de peer vacío".into()));
        }

        Ok((host, port, is_onion))
    }

    /// Deriva un SocketAddr virtual determinista para peers Onion dentro del rango privado 127.128.0.0/16.
    /// Esto permite a PeerBook y las tablas de enrutamiento registrar el peer de forma unívoca en memoria.
    pub fn derive_virtual_addr(onion_host: &str, port: u16) -> SocketAddr {
        let mut hasher_state = 0x811c9dc5u32; // FNV-1a simple y determinista
        for b in onion_host.as_bytes() {
            hasher_state ^= *b as u32;
            hasher_state = hasher_state.wrapping_mul(0x01000193);
        }

        let octet3 = ((hasher_state >> 8) & 0xFF) as u8;
        let octet4 = ((hasher_state) & 0xFE) as u8 | 1; // Asegurar que sea >= 1

        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 128, octet3, octet4)), port)
    }

    /// Detecta el proxy SOCKS5 local disponible para Tor.
    async fn detect_tor_proxy() -> Result<SocketAddr, NetworkError> {
        if let Ok(env_proxy) = std::env::var("TOR_PROXY") {
            if let Ok(addr) = env_proxy.parse::<SocketAddr>() {
                return Ok(addr);
            }
        }

        let addr_9050: SocketAddr = DEFAULT_TOR_SOCKS_PROXY.parse().unwrap();
        if TcpStream::connect(addr_9050).await.is_ok() {
            return Ok(addr_9050);
        }

        let addr_9150: SocketAddr = TOR_BROWSER_SOCKS_PROXY.parse().unwrap();
        if TcpStream::connect(addr_9150).await.is_ok() {
            return Ok(addr_9150);
        }

        Err(NetworkError::ConnectionFailed(
            "No se detectó un cliente Tor local en marcha (127.0.0.1:9050 o 9150). \
             Inicia el servicio Tor o Tor Browser para conectar a peers .onion."
                .into(),
        ))
    }

    /// Conexión SOCKS5 RFC 1928 pura sobre Tokio TCP para enrutar hacia dominios .onion.
    async fn connect_socks5(
        proxy_addr: SocketAddr,
        target_host: &str,
        target_port: u16,
    ) -> Result<TcpStream, NetworkError> {
        let mut stream = TcpStream::connect(proxy_addr)
            .await
            .map_err(|e| NetworkError::ConnectionFailed(format!("Fallo al conectar al proxy Tor SOCKS5: {}", e)))?;

        // 1. Negociación: SOCKS5 (0x05), 1 método, Sin Auth (0x00)
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| NetworkError::ConnectionFailed(format!("Fallo saludo SOCKS5: {}", e)))?;

        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .await
            .map_err(|e| NetworkError::ConnectionFailed(format!("Fallo respuesta SOCKS5: {}", e)))?;

        if auth_resp[0] != 0x05 || auth_resp[1] != 0x00 {
            return Err(NetworkError::ConnectionFailed("Proxy SOCKS5 rechazó la conexión anónima".into()));
        }

        // 2. Comando CONNECT (0x01), Reservado (0x00), Tipo DOMAINNAME (0x03)
        let host_bytes = target_host.as_bytes();
        if host_bytes.len() > 255 {
            return Err(NetworkError::InvalidAddress("Dirección Onion excede 255 caracteres".into()));
        }

        let mut req = Vec::with_capacity(7 + host_bytes.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
        req.extend_from_slice(host_bytes);
        req.extend_from_slice(&target_port.to_be_bytes());

        stream
            .write_all(&req)
            .await
            .map_err(|e| NetworkError::ConnectionFailed(format!("Fallo al enviar comando SOCKS5 CONNECT: {}", e)))?;

        // 3. Respuesta del proxy SOCKS5
        let mut resp_header = [0u8; 4];
        stream
            .read_exact(&mut resp_header)
            .await
            .map_err(|e| NetworkError::ConnectionFailed(format!("Fallo al leer respuesta CONNECT: {}", e)))?;

        if resp_header[0] != 0x05 || resp_header[1] != 0x00 {
            return Err(NetworkError::ConnectionFailed(format!(
                "Error en circuito Tor al conectar a {}:{} (código SOCKS5 0x{:02x})",
                target_host, target_port, resp_header[1]
            )));
        }

        // Consumir dirección y puerto devueltos por el proxy
        match resp_header[3] {
            0x01 => {
                let mut buf = [0u8; 4 + 2];
                let _ = stream.read_exact(&mut buf).await;
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                let _ = stream.read_exact(&mut len_buf).await;
                let mut domain_buf = vec![0u8; len_buf[0] as usize + 2];
                let _ = stream.read_exact(&mut domain_buf).await;
            }
            0x04 => {
                let mut buf = [0u8; 16 + 2];
                let _ = stream.read_exact(&mut buf).await;
            }
            _ => {}
        }

        Ok(stream)
    }
}
