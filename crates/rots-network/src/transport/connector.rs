//! Conector de red P2P con soporte para IP directa, resolución DNS y circuitos Tor Onion v3 (SOCKS5).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::NetworkError;
use crate::transport::i2p_sam::{I2pSamSession, DEFAULT_I2P_SAM_ADDR};

/// Modo de transporte P2P soportado por ROTS (compatible con PCs domésticas sin VPS).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum TransportMode {
    /// Conexiones directas TCP/IP (soporta además `.onion` y `.b32.i2p` salientes).
    #[default]
    Direct,
    /// Solo Tor `.onion` v3 (anti-fuga de IP).
    TorOnly,
    /// Solo I2P `.b32.i2p` vía I2Pd SAMv3 (anónimo sin VPS ni apertura de puertos).
    I2pOnly,
    /// Modo híbrido (directo + Tor + I2P).
    Hybrid,
}

pub const DEFAULT_TOR_SOCKS_PROXY: &str = "127.0.0.1:9050";
pub const TOR_BROWSER_SOCKS_PROXY: &str = "127.0.0.1:9150";
pub const TOR_CONNECT_TIMEOUT: Duration = Duration::from_secs(45);
pub const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Conector universal para nodos pares en la red P2P de ROTS.
pub struct PeerConnector;

impl PeerConnector {
    /// A-11 / R2-A09: Detecta direcciones IP no globales (privadas, loopback, link-local, CGNAT,
    /// rangos reservados IETF/RFC, IPv4-mapped IPv6, NAT64, ULA `fc00::/7`, link-local `fe80::/10`, `fec0::/10`).
    pub fn is_non_global_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || o[0] == 0
                    || (o[0] == 100 && (o[1] & 0xC0) == 64)
                    || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                    || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                    || o[0] >= 240
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return Self::is_non_global_ip(IpAddr::V4(v4));
                }
                let seg = v6.segments();
                let s0 = seg[0];
                // NAT64 64:ff9b::/96
                let is_nat64 = s0 == 0x0064
                    && seg[1] == 0xff9b
                    && seg[2] == 0
                    && seg[3] == 0
                    && seg[4] == 0
                    && seg[5] == 0;
                // IPv4-compatible ::a.b.c.d (obsoleto)
                let is_v4_compat = seg[0..6].iter().all(|&s| s == 0) && (seg[6] != 0 || seg[7] > 1);
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (s0 & 0xfe00) == 0xfc00
                    || (s0 & 0xffc0) == 0xfe80
                    || (s0 & 0xffc0) == 0xfec0
                    || is_nat64
                    || is_v4_compat
            }
        }
    }

    /// A-11 / R2-A09: Valida que un endpoint recibido vía PEX sea un Tor v3 `.onion` (56 chars base32),
    /// un `.b32.i2p` válido (52 chars base32) o una IP pública global válida.
    pub fn is_valid_pex_endpoint(ep: &str) -> bool {
        let trimmed = ep.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return false;
        }
        if let Ok(addr) = trimmed.parse::<SocketAddr>() {
            return addr.port() > 0 && !Self::is_non_global_ip(addr.ip());
        }
        if let Some((host, port_str)) = trimmed.rsplit_once(':') {
            let Ok(port) = port_str.parse::<u16>() else { return false };
            if port == 0 {
                return false;
            }
            let h = host.to_ascii_lowercase();
            if let Some(stem) = h.strip_suffix(".onion") {
                return stem.len() == 56
                    && stem.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'));
            }
            if h.ends_with(".b32.i2p") {
                return Self::is_valid_i2p_b32_host(&h);
            }
            return false;
        }
        false
    }
    /// Conecta con un endpoint remoto que puede ser una IP:puerto ("192.168.1.1:9001"),
    /// un nombre de dominio ("nodo.rots.net:9001") o un servicio oculto Tor v3 ("xyz...onion:9001").
    pub async fn connect(endpoint: &str) -> Result<(TcpStream, SocketAddr), NetworkError> {
        Self::connect_with_policy(endpoint, false).await
    }

    /// Conecta con un endpoint aplicando política `tor_only` y permitiendo direcciones literales no globales
    /// (compatibilidad con nodos locales/pruebas). Para orígenes públicos/PEX use `connect_public`.
    pub async fn connect_with_policy(
        endpoint: &str,
        tor_only: bool,
    ) -> Result<(TcpStream, SocketAddr), NetworkError> {
        Self::connect_with_policy_and_scope(endpoint, tor_only, true).await
    }

    /// Conecta con un endpoint público (p. ej. PEX) rechazando también direcciones literales no globales (AUD17-B03).
    pub async fn connect_public(
        endpoint: &str,
        tor_only: bool,
    ) -> Result<(TcpStream, SocketAddr), NetworkError> {
        Self::connect_with_policy_and_scope(endpoint, tor_only, false).await
    }

    /// Conecta con un endpoint aplicando `tor_only` (anti-fuga de IP) y control de ámbito `allow_non_global` (AUD17-B03).
    /// Si `tor_only` es `true`, rechaza cualquier endpoint que no sea `.onion` antes de realizar DNS o TCP directo.
    /// Si `allow_non_global` es `false`, rechaza también literales `SocketAddr` con IPs no globales.
    pub async fn connect_with_policy_and_scope(
        endpoint: &str,
        tor_only: bool,
        allow_non_global: bool,
    ) -> Result<(TcpStream, SocketAddr), NetworkError> {
        let (host, port, is_onion) = Self::parse_endpoint(endpoint)?;

        if tor_only && !is_onion {
            return Err(NetworkError::ConnectionFailed(format!(
                "Modo tor_only activo: endpoint no-.onion rechazado ({endpoint}) para evitar fuga de IP"
            )));
        }

        if is_onion {
            let proxy_addr = Self::detect_tor_proxy().await?;
            let stream = tokio::time::timeout(
                TOR_CONNECT_TIMEOUT,
                Self::connect_socks5(proxy_addr, &host, port),
            )
            .await
            .map_err(|_| {
                NetworkError::ConnectionFailed(format!(
                    "Timeout conectando por circuito Tor a {}:{}",
                    host, port
                ))
            })??;
            let virtual_addr = Self::derive_virtual_addr(&host, port);
            Ok((stream, virtual_addr))
        } else {
            // R2-A09 / MED-05: Jamás resolver dominios .b32.i2p / .i2p / .onion (ni con punto FQDN final) por DNS clearnet
            let h_lower = host.trim_end_matches('.').to_ascii_lowercase();
            if h_lower.contains(".i2p") || h_lower.contains(".onion") {
                return Err(NetworkError::ConnectionFailed(format!(
                    "Host overlay malformado o sin transporte activo rechazado antes de DNS clearnet: {host}"
                )));
            }
            // Intentar parsear directo como SocketAddr
            if let Ok(addr) = format!("{}:{}", host, port).parse::<SocketAddr>() {
                if !allow_non_global && Self::is_non_global_ip(addr.ip()) {
                    return Err(NetworkError::ConnectionFailed(format!(
                        "Dirección IP no global rechazada por política pública anti-SSRF: {addr}"
                    )));
                }
                let stream = tokio::time::timeout(DIRECT_CONNECT_TIMEOUT, TcpStream::connect(addr))
                    .await
                    .map_err(|_| NetworkError::ConnectionFailed(format!("Timeout conectando a {addr}")))?
                    .map_err(|e| NetworkError::ConnectionFailed(e.to_string()))?;
                Ok((stream, addr))
            } else {
                // Resolución DNS para hostnames con timeout acotado y filtro anti-SSRF (AUD7-B06)
                let lookup = tokio::time::timeout(
                    DIRECT_CONNECT_TIMEOUT,
                    tokio::net::lookup_host(format!("{}:{}", host, port)),
                )
                .await
                .map_err(|_| {
                    NetworkError::ConnectionFailed(format!("Timeout DNS resolviendo {}:{}", host, port))
                })?
                .map_err(|e| NetworkError::ConnectionFailed(format!("Error DNS en {}: {}", host, e)))?;

                for addr in lookup {
                    if Self::is_non_global_ip(addr.ip()) {
                        continue;
                    }
                    if let Ok(Ok(stream)) =
                        tokio::time::timeout(DIRECT_CONNECT_TIMEOUT, TcpStream::connect(addr)).await
                    {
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

        let (host, port) = if clean.starts_with('[') {
            if let Some(bracket_end) = clean.find(']') {
                let h = clean[..=bracket_end].to_string();
                let rest = &clean[bracket_end + 1..];
                if let Some(p_str) = rest.strip_prefix(':') {
                    let port_num = p_str
                        .parse::<u16>()
                        .map_err(|e| NetworkError::InvalidAddress(format!("Puerto inválido '{}': {}", p_str, e)))?;
                    (h, port_num)
                } else if rest.is_empty() {
                    (h, 9001)
                } else {
                    return Err(NetworkError::InvalidAddress(format!("Endpoint IPv6 inválido '{}'", clean)));
                }
            } else {
                return Err(NetworkError::InvalidAddress(format!("Corchete IPv6 sin cerrar '{}'", clean)));
            }
        } else if let Some((h, p)) = clean.rsplit_once(':') {
            let port_num = p
                .parse::<u16>()
                .map_err(|e| NetworkError::InvalidAddress(format!("Puerto inválido '{}': {}", p, e)))?;
            (h.to_string(), port_num)
        } else {
            (clean.to_string(), 9001)
        };

        let host = host.trim_end_matches('.').to_string();
        if host.is_empty() {
            return Err(NetworkError::InvalidAddress("Host de peer vacío".into()));
        }

        let host_lower = host.to_ascii_lowercase();
        let is_onion = if let Some(label) = host_lower.strip_suffix(".onion") {
            if label.len() != 56 || !label.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')) {
                return Err(NetworkError::InvalidAddress(format!(
                    "Dirección .onion v3 inválida (debe tener 56 caracteres base32): '{host}'"
                )));
            }
            true
        } else {
            if host_lower.contains(".onion") {
                return Err(NetworkError::InvalidAddress(format!(
                    "Hostname con sufijo .onion falsificado rechazado: '{host}'"
                )));
            }
            false
        };

        Ok((host, port, is_onion))
    }

    /// Comprueba si un host es una dirección canónica I2P `.b32.i2p` (52..=60 caracteres base32).
    pub fn is_valid_i2p_b32_host(host: &str) -> bool {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(label) = lower.strip_suffix(".b32.i2p") {
            (52..=60).contains(&label.len())
                && label.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        } else {
            false
        }
    }

    /// Deriva un `SocketAddr` virtual determinista para peers I2P dentro del bloque `127.192.0.0/10`
    /// (sin colisión con `127.128.0.0/10` reservado para peers `.onion`).
    pub fn derive_i2p_virtual_addr(i2p_host: &str, port: u16) -> SocketAddr {
        let digest = rots_crypto_hash::hash512_with_domain(
            b"ROTS-I2P-VIRTUAL-ADDR-V1",
            i2p_host.to_ascii_lowercase().as_bytes(),
        );
        let b = digest.as_bytes();
        // 127.(192..=255).b1.(b2 | 1) => 64 * 256 * 128 = 2.097.152 direcciones distintas
        let octet2 = 192u8 + (b[0] & 0x3F);
        let octet3 = b[1];
        let octet4 = (b[2] & 0xFE) | 1;

        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, octet2, octet3, octet4)), port)
    }

    /// Conecta con un endpoint aplicando `TransportMode` completo (Direct, TorOnly, I2pOnly, Hybrid)
    /// permitiendo direcciones literales no globales (peers locales/bootstrap explícitos).
    pub async fn connect_with_transport(
        endpoint: &str,
        mode: TransportMode,
        i2p_sam_addr: Option<&str>,
        i2p_session_id: Option<&str>,
    ) -> Result<(TcpStream, SocketAddr), NetworkError> {
        Self::connect_with_transport_and_scope(endpoint, mode, i2p_sam_addr, i2p_session_id, true)
            .await
    }

    /// Conecta con un endpoint aplicando `TransportMode` completo y control de ámbito `allow_non_global`.
    /// Cuando `allow_non_global` es `false` (peers descubiertos por PEX/discovery), usa `connect_public`.
    pub async fn connect_with_transport_and_scope(
        endpoint: &str,
        mode: TransportMode,
        i2p_sam_addr: Option<&str>,
        i2p_session_id: Option<&str>,
        allow_non_global: bool,
    ) -> Result<(TcpStream, SocketAddr), NetworkError> {
        let (host, port, is_onion) = Self::parse_endpoint(endpoint)?;
        let is_i2p = Self::is_valid_i2p_b32_host(&host);

        match mode {
            TransportMode::TorOnly if !is_onion => {
                return Err(NetworkError::ConnectionFailed(format!(
                    "Modo TorOnly activo: endpoint no-.onion rechazado ({endpoint})"
                )));
            }
            TransportMode::I2pOnly if !is_i2p => {
                return Err(NetworkError::ConnectionFailed(format!(
                    "Modo I2pOnly activo: endpoint no-.b32.i2p rechazado ({endpoint}) para evitar fuga de IP"
                )));
            }
            _ => {}
        }

        if is_i2p {
            let sam_addr = i2p_sam_addr.unwrap_or(DEFAULT_I2P_SAM_ADDR);
            let session_id = i2p_session_id.unwrap_or("rots_p2p_1");
            let stream = I2pSamSession::connect_stream(sam_addr, session_id, &host).await?;
            let virtual_addr = Self::derive_i2p_virtual_addr(&host, port);
            return Ok((stream, virtual_addr));
        }

        if !allow_non_global {
            Self::connect_public(endpoint, mode == TransportMode::TorOnly).await
        } else {
            Self::connect_with_policy(endpoint, mode == TransportMode::TorOnly).await
        }
    }

    /// Deriva un SocketAddr virtual determinista para peers Onion dentro del bloque `127.128.0.0/10`
    /// usando BLAKE3-512 (~4 millones de direcciones sin colisiones FNV-1a).
    pub fn derive_virtual_addr(onion_host: &str, port: u16) -> SocketAddr {
        let digest = rots_crypto_hash::hash512_with_domain(
            b"ROTS-ONION-VIRTUAL-ADDR-V2",
            onion_host.to_ascii_lowercase().as_bytes(),
        );
        let b = digest.as_bytes();
        // 127.(128..=191).b1.(b2 | 1) => 64 * 256 * 128 = 2.097.152 direcciones distintas
        let octet2 = 128u8 + (b[0] & 0x3F);
        let octet3 = b[1];
        let octet4 = (b[2] & 0xFE) | 1;

        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, octet2, octet3, octet4)), port)
    }

    /// Detecta el proxy SOCKS5 local disponible para Tor.
    pub async fn detect_tor_proxy() -> Result<SocketAddr, NetworkError> {
        if let Ok(env_proxy) = std::env::var("TOR_PROXY") {
            if let Ok(addr) = env_proxy.parse::<SocketAddr>() {
                return Ok(addr);
            }
        }

        const TOR_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

        let addr_9050: SocketAddr = DEFAULT_TOR_SOCKS_PROXY.parse().unwrap();
        if matches!(
            tokio::time::timeout(TOR_PROBE_TIMEOUT, TcpStream::connect(addr_9050)).await,
            Ok(Ok(_))
        ) {
            return Ok(addr_9050);
        }

        let addr_9150: SocketAddr = TOR_BROWSER_SOCKS_PROXY.parse().unwrap();
        if matches!(
            tokio::time::timeout(TOR_PROBE_TIMEOUT, TcpStream::connect(addr_9150)).await,
            Ok(Ok(_))
        ) {
            return Ok(addr_9150);
        }

        Err(NetworkError::ConnectionFailed(
            "No se detectó un cliente Tor local en marcha (127.0.0.1:9050 o 9150). \
             Inicia el servicio Tor o Tor Browser para conectar a peers .onion."
                .into(),
        ))
    }

    /// Conexión SOCKS5 RFC 1928 pura sobre Tokio TCP para enrutar hacia dominios .onion o proxies Tor.
    pub async fn connect_socks5(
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

        // Consumir dirección y puerto devueltos por el proxy propagando errores de lectura
        match resp_header[3] {
            0x01 => {
                let mut buf = [0u8; 4 + 2];
                stream
                    .read_exact(&mut buf)
                    .await
                    .map_err(|e| NetworkError::ConnectionFailed(format!("Fallo leyendo BND.ADDR IPv4 SOCKS5: {e}")))?;
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                stream
                    .read_exact(&mut len_buf)
                    .await
                    .map_err(|e| NetworkError::ConnectionFailed(format!("Fallo leyendo longitud BND.ADDR SOCKS5: {e}")))?;
                let mut domain_buf = vec![0u8; len_buf[0] as usize + 2];
                stream
                    .read_exact(&mut domain_buf)
                    .await
                    .map_err(|e| NetworkError::ConnectionFailed(format!("Fallo leyendo BND.ADDR dominio SOCKS5: {e}")))?;
            }
            0x04 => {
                let mut buf = [0u8; 16 + 2];
                stream
                    .read_exact(&mut buf)
                    .await
                    .map_err(|e| NetworkError::ConnectionFailed(format!("Fallo leyendo BND.ADDR IPv6 SOCKS5: {e}")))?;
            }
            other => {
                return Err(NetworkError::ConnectionFailed(format!(
                    "Tipo de dirección BND.ADDR SOCKS5 desconocido: 0x{other:02x}"
                )));
            }
        }

        Ok(stream)
    }
}

#[cfg(test)]
mod aud17_connector_tests {
    use super::*;

    #[tokio::test]
    async fn test_aud17_b03_connect_public_rejects_literal_non_global_ips() {
        for ep in [
            "127.0.0.1:9001",
            "10.0.0.1:9001",
            "192.168.1.1:9001",
            "[::1]:9001",
            "[::ffff:127.0.0.1]:9001",
        ] {
            let err = PeerConnector::connect_public(ep, false)
                .await
                .expect_err("connect_public debe rechazar IP literal no global");
            assert!(
                err.to_string().contains("no global"),
                "error inesperado para {ep}: {err}"
            );
        }
    }
}
