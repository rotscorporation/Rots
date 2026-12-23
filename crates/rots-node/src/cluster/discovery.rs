//! Descubridor de pares y validadores desde un directorio HTTP/HTTPS (Cloudflare Pages / Workers).
//!
//! Permite que los nodos validadores descarguen dinámicamente la lista de nodos pares activos
//! (.onion o IP) sin necesidad de editar manualmente los archivos de configuración con cada nuevo participante.

use serde::Deserialize;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const MAX_DISCOVERY_RESP_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
pub struct DiscoveryValidatorEntry {
    #[serde(alias = "endpoint", alias = "address", alias = "peer")]
    pub onion: Option<String>,
    #[serde(alias = "id", alias = "pubkey")]
    pub validator_key: Option<String>,
    pub weight: Option<u64>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct DiscoveryPendingTx {
    pub tx_hash: Option<String>,
    pub raw_tx: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub amount: Option<f64>,
}

#[derive(Debug, Deserialize)]
pub struct DiscoveryTxPayload {
    pub transactions: Option<Vec<DiscoveryPendingTx>>,
}

#[derive(Debug, Deserialize)]
pub struct DiscoveryPayload {
    pub network: Option<String>,
    pub peers: Option<Vec<String>>,
    pub validators: Option<Vec<DiscoveryValidatorEntry>>,
}

pub struct PeerDiscovery;

impl PeerDiscovery {
    /// Descarga la lista de peers desde una URL HTTP o HTTPS.
    pub fn fetch_peers(url: &str) -> Result<Vec<String>, String> {
        Self::fetch_peers_with_tor(url, false)
    }

    /// Descarga la lista de peers enrutando por Tor SOCKS5 si `tor_only` está activo o si hay un proxy Tor local.
    pub fn fetch_peers_with_tor(url: &str, tor_only: bool) -> Result<Vec<String>, String> {
        let body = Self::http_get(url, tor_only)?;
        Self::parse_peers_response(&body)
    }

    /// Descarga las transacciones pendientes difundidas a través del portal Cloudflare Pages (/api/tx).
    pub fn fetch_pending_txs(tx_url: &str) -> Result<Vec<DiscoveryPendingTx>, String> {
        Self::fetch_pending_txs_with_tor(tx_url, false)
    }

    /// Descarga las transacciones pendientes respetando la política Tor.
    pub fn fetch_pending_txs_with_tor(
        tx_url: &str,
        tor_only: bool,
    ) -> Result<Vec<DiscoveryPendingTx>, String> {
        let body = Self::http_get(tx_url, tor_only)?;

        if let Ok(payload) = serde_json::from_str::<DiscoveryTxPayload>(&body) {
            if let Some(txs) = payload.transactions {
                return Ok(txs);
            }
        }
        Ok(Vec::new())
    }

    /// Descarga los validadores registrados desde la URL de descubrimiento para sincronizar el comité BFT génesis (Opción B).
    pub fn fetch_committee_validators(url: &str) -> Result<Vec<DiscoveryValidatorEntry>, String> {
        Self::fetch_committee_validators_with_tor(url, false)
    }

    /// Descarga un archivo `committee.txt` en texto plano desde Cloudflare (vía Tor si `tor_only` está activo).
    pub fn fetch_committee_txt_with_tor(url: &str, tor_only: bool) -> Result<String, String> {
        let body = Self::http_get(url, tor_only)?;
        let trimmed = body.trim();
        if trimmed.is_empty() || trimmed.starts_with("<!DOCTYPE") || trimmed.starts_with("<html") {
            return Err("Respuesta vacía o HTML (committee.txt no publicado en esta URL)".into());
        }
        Ok(body)
    }

    /// Descarga validadores desde Cloudflare respetando la política Tor.
    pub fn fetch_committee_validators_with_tor(
        url: &str,
        tor_only: bool,
    ) -> Result<Vec<DiscoveryValidatorEntry>, String> {
        let body = Self::http_get(url, tor_only)?;

        if let Ok(payload) = serde_json::from_str::<DiscoveryPayload>(&body) {
            if let Some(vals) = payload.validators {
                return Ok(vals);
            }
        }
        Ok(Vec::new())
    }

    /// Analiza el contenido de la respuesta (admite JSON estructurado, array JSON simple o texto plano).
    pub fn parse_peers_response(content: &str) -> Result<Vec<String>, String> {
        let content = content.trim().trim_start_matches('\u{feff}');
        if content.is_empty() {
            return Ok(Vec::new());
        }

        let mut discovered = Vec::new();

        // Intento 1: Objeto JSON con campo `peers` o `validators`
        if let Ok(payload) = serde_json::from_str::<DiscoveryPayload>(content) {
            if let Some(peers) = payload.peers {
                for p in peers {
                    let cleaned = Self::clean_endpoint(&p);
                    if !cleaned.is_empty() && !discovered.contains(&cleaned) {
                        discovered.push(cleaned);
                    }
                }
            }

            if let Some(validators) = payload.validators {
                for v in validators {
                    if let Some(endpoint) = v.onion {
                        let cleaned = Self::clean_endpoint(&endpoint);
                        if !cleaned.is_empty() && !discovered.contains(&cleaned) {
                            discovered.push(cleaned);
                        }
                    }
                }
            }

            if !discovered.is_empty() {
                return Ok(discovered);
            }
        }

        // Intento 2: Array JSON plano de strings `["val1.onion:9001", "val2.onion:9001"]`
        if let Ok(peer_list) = serde_json::from_str::<Vec<String>>(content) {
            for p in peer_list {
                let cleaned = Self::clean_endpoint(&p);
                if !cleaned.is_empty() && !discovered.contains(&cleaned) {
                    discovered.push(cleaned);
                }
            }
            if !discovered.is_empty() {
                return Ok(discovered);
            }
        }

        // Intento 3: Texto plano (una dirección o endpoint por línea)
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            let cleaned = Self::clean_endpoint(line);
            if !cleaned.is_empty() && !discovered.contains(&cleaned) {
                discovered.push(cleaned);
            }
        }

        Ok(discovered)
    }

    /// Normaliza y valida un endpoint de peer (ej. añade puerto 9001 por defecto si no tiene puerto).
    fn clean_endpoint(endpoint: &str) -> String {
        let mut ep = endpoint.trim().to_string();
        if ep.starts_with("http://") {
            ep = ep.trim_start_matches("http://").to_string();
        } else if ep.starts_with("https://") {
            ep = ep.trim_start_matches("https://").to_string();
        }
        if ep.ends_with('/') {
            ep.pop();
        }

        if ep.is_empty() {
            return String::new();
        }

        // Si no especifica puerto, por defecto puerto P2P BFT 9001
        if !ep.contains(':') {
            format!("{}:9001", ep)
        } else {
            ep
        }
    }

    /// Registra el endpoint (.onion o IP) de este nodo en el directorio central de Cloudflare.
    pub fn register_peer(
        url: &str,
        onion: &str,
        validator_key: Option<&str>,
        weight: u64,
    ) -> Result<(), String> {
        Self::register_peer_with_tor(url, onion, validator_key, weight, false)
    }

    /// Registra el endpoint en el directorio central enrutando por Tor SOCKS5 si está disponible o si `tor_only` es `true`.
    pub fn register_peer_with_tor(
        url: &str,
        onion: &str,
        validator_key: Option<&str>,
        weight: u64,
        tor_only: bool,
    ) -> Result<(), String> {
        let payload = serde_json::json!({
            "onion": onion,
            "validator_key": validator_key.unwrap_or(""),
            "weight": weight
        });
        let body_str = payload.to_string();
        let (_status, _resp) = Self::http_post_json(url, &body_str, tor_only)?;
        Ok(())
    }

    fn detect_tor_socks5() -> Option<SocketAddr> {
        if let Ok(env_proxy) = std::env::var("TOR_PROXY") {
            if let Ok(addr) = env_proxy.parse::<SocketAddr>() {
                if TcpStream::connect_timeout(&addr, Duration::from_millis(400)).is_ok() {
                    return Some(addr);
                }
            }
        }
        for candidate in ["127.0.0.1:9050", "127.0.0.1:9150"] {
            if let Ok(addr) = candidate.parse::<SocketAddr>() {
                if TcpStream::connect_timeout(&addr, Duration::from_millis(350)).is_ok() {
                    return Some(addr);
                }
            }
        }
        None
    }

    fn http_get(url: &str, tor_only: bool) -> Result<String, String> {
        let is_onion = url.to_ascii_lowercase().contains(".onion");
        if let Some(proxy) = Self::detect_tor_socks5() {
            return Self::socks5_http_request(proxy, "GET", url, None);
        }
        if tor_only || is_onion {
            return Err(format!(
                "No se detectó proxy Tor SOCKS5 (9050/9150) para consultar {} sin exponer la IP real",
                url
            ));
        }

        let response = ureq::get(url)
            .timeout(Duration::from_secs(10))
            .set("User-Agent", "Rots-Node-Discovery/1.0")
            .call()
            .map_err(|e| format!("Fallo en petición HTTP a {}: {}", url, e))?;

        let mut buf = Vec::new();
        response
            .into_reader()
            .take(MAX_DISCOVERY_RESP_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Error al leer cuerpo de respuesta desde {}: {}", url, e))?;
        if buf.len() as u64 > MAX_DISCOVERY_RESP_BYTES {
            return Err(format!(
                "Respuesta HTTP desde {} excede el límite máximo de {} bytes",
                url, MAX_DISCOVERY_RESP_BYTES
            ));
        }
        String::from_utf8(buf)
            .map_err(|e| format!("Respuesta HTTP desde {} no es UTF-8 válido: {}", url, e))
    }

    fn http_post_json(url: &str, json_body: &str, tor_only: bool) -> Result<(u16, String), String> {
        let is_onion = url.to_ascii_lowercase().contains(".onion");
        if let Some(proxy) = Self::detect_tor_socks5() {
            let resp = Self::socks5_http_request(proxy, "POST", url, Some(json_body))?;
            return Ok((200, resp));
        }
        if tor_only || is_onion {
            return Err(format!(
                "No se detectó proxy Tor SOCKS5 (9050/9150) para publicar en {} sin exponer la IP real",
                url
            ));
        }

        let payload: serde_json::Value = serde_json::from_str(json_body)
            .map_err(|e| format!("JSON interno inválido: {}", e))?;
        let response = ureq::post(url)
            .timeout(Duration::from_secs(10))
            .set("User-Agent", "Rots-Node-Discovery/1.0")
            .set("Content-Type", "application/json")
            .send_json(payload)
            .map_err(|e| format!("Fallo en petición POST de registro a {}: {}", url, e))?;

        let status = response.status();
        let mut buf = Vec::new();
        response
            .into_reader()
            .take(MAX_DISCOVERY_RESP_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Error al leer respuesta POST desde {}: {}", url, e))?;
        if buf.len() as u64 > MAX_DISCOVERY_RESP_BYTES {
            return Err(format!(
                "Respuesta HTTP POST desde {} excede el límite máximo de {} bytes",
                url, MAX_DISCOVERY_RESP_BYTES
            ));
        }
        let text = String::from_utf8(buf)
            .map_err(|e| format!("Respuesta HTTP POST desde {} no es UTF-8 válido: {}", url, e))?;
        if (200..300).contains(&status) {
            Ok((status, text))
        } else {
            Err(format!("Error HTTP al registrar nodo (código {})", status))
        }
    }

    pub fn parse_http_url(url: &str) -> Result<(bool, String, u16, String), String> {
        let trimmed = url.trim();
        let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(format!("Esquema HTTP inválido en URL '{}'", url));
        };

        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };

        let default_port = if is_https { 443 } else { 80 };
        let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            let p_num = p.parse::<u16>().map_err(|e| format!("Puerto inválido en URL '{}': {}", url, e))?;
            (h.to_string(), p_num)
        } else {
            (authority.to_string(), default_port)
        };

        if host.is_empty() {
            return Err(format!("Host vacío en URL '{}'", url));
        }
        if host
            .chars()
            .any(|c| c.is_ascii_control() || c.is_ascii_whitespace())
            || path
                .chars()
                .any(|c| c.is_ascii_control() || c.is_ascii_whitespace())
        {
            return Err(format!(
                "URL contiene caracteres de control o espacios inválidos: '{}'",
                url
            ));
        }
        Ok((is_https, host, port, path.to_string()))
    }

    fn connect_socks5_blocking(
        proxy: SocketAddr,
        host: &str,
        port: u16,
    ) -> Result<TcpStream, String> {
        let mut stream = TcpStream::connect_timeout(&proxy, Duration::from_secs(10))
            .map_err(|e| format!("Fallo conectando al proxy Tor SOCKS5 {}: {}", proxy, e))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

        stream
            .write_all(&[0x05, 0x01, 0x00])
            .map_err(|e| format!("Error enviando saludo SOCKS5: {}", e))?;
        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .map_err(|e| format!("Error leyendo saludo SOCKS5: {}", e))?;
        if auth_resp != [0x05, 0x00] {
            return Err("Proxy SOCKS5 rechazó autenticación anónima".into());
        }

        let host_bytes = host.as_bytes();
        if host_bytes.len() > 255 {
            return Err("Host excede límite SOCKS5 de 255 bytes".into());
        }
        let mut req = Vec::with_capacity(7 + host_bytes.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
        req.extend_from_slice(host_bytes);
        req.extend_from_slice(&port.to_be_bytes());
        stream
            .write_all(&req)
            .map_err(|e| format!("Error enviando CONNECT SOCKS5: {}", e))?;

        let mut hdr = [0u8; 4];
        stream
            .read_exact(&mut hdr)
            .map_err(|e| format!("Error leyendo respuesta CONNECT SOCKS5: {}", e))?;
        if hdr[0] != 0x05 || hdr[1] != 0x00 {
            return Err(format!("Error SOCKS5 CONNECT hacia {}:{} (0x{:02x})", host, port, hdr[1]));
        }
        match hdr[3] {
            0x01 => {
                let mut discard = [0u8; 6];
                stream.read_exact(&mut discard).map_err(|e| format!("Error BND.ADDR IPv4: {}", e))?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).map_err(|e| format!("Error len BND.ADDR: {}", e))?;
                let mut discard = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut discard).map_err(|e| format!("Error BND.ADDR dominio: {}", e))?;
            }
            0x04 => {
                let mut discard = [0u8; 18];
                stream.read_exact(&mut discard).map_err(|e| format!("Error BND.ADDR IPv6: {}", e))?;
            }
            other => return Err(format!("Tipo BND.ADDR SOCKS5 desconocido: 0x{other:02x}")),
        }

        Ok(stream)
    }

    fn socks5_http_request(
        proxy: SocketAddr,
        method: &str,
        url: &str,
        body_opt: Option<&str>,
    ) -> Result<String, String> {
        let (is_https, host, port, path) = Self::parse_http_url(url)?;
        let tcp = Self::connect_socks5_blocking(proxy, &host, port)?;

        let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
            host.clone()
        } else {
            format!("{}:{}", host, port)
        };

        let req_str = if let Some(body) = body_opt {
            format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Rots-Node-Discovery/1.0\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n{}",
                method,
                path,
                host_header,
                body.len(),
                body
            )
        } else {
            format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Rots-Node-Discovery/1.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
                method, path, host_header
            )
        };

        let mut raw_resp = Vec::new();
        if is_https {
            let root_store = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let tls_config = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let server_name = rustls_pki_types::ServerName::try_from(host.clone())
                .map_err(|_| format!("Nombre TLS inválido '{}'", host))?;
            let conn = rustls::ClientConnection::new(Arc::new(tls_config), server_name)
                .map_err(|e| format!("Error TLS inicializando {}: {}", host, e))?;
            let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
            tls_stream
                .write_all(req_str.as_bytes())
                .and_then(|_| tls_stream.flush())
                .map_err(|e| format!("Error enviando HTTPS vía Tor a {}: {}", url, e))?;
            if let Err(e) = tls_stream
                .take(MAX_DISCOVERY_RESP_BYTES.saturating_add(1))
                .read_to_end(&mut raw_resp)
            {
                if !(e.kind() == std::io::ErrorKind::UnexpectedEof && !raw_resp.is_empty()) {
                    return Err(format!("Error leyendo respuesta HTTPS vía Tor desde {}: {}", url, e));
                }
            }
        } else {
            let mut tcp = tcp;
            tcp.write_all(req_str.as_bytes())
                .and_then(|_| tcp.flush())
                .map_err(|e| format!("Error enviando HTTP vía Tor a {}: {}", url, e))?;
            tcp.take(MAX_DISCOVERY_RESP_BYTES.saturating_add(1))
                .read_to_end(&mut raw_resp)
                .map_err(|e| format!("Error leyendo respuesta HTTP vía Tor desde {}: {}", url, e))?;
        }
        if raw_resp.len() as u64 > MAX_DISCOVERY_RESP_BYTES {
            return Err(format!(
                "Respuesta de descubrimiento excede el límite de {} bytes desde {}",
                MAX_DISCOVERY_RESP_BYTES, url
            ));
        }

        let sep_pos = raw_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| format!("Respuesta HTTP incompleta desde {} vía Tor", url))?;
        let headers = String::from_utf8_lossy(&raw_resp[..sep_pos]);
        let body_bytes = &raw_resp[sep_pos + 4..];

        let status_code = headers
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status_code) {
            return Err(format!("Error HTTP {} vía Tor desde {}", status_code, url));
        }

        let is_chunked = headers
            .lines()
            .any(|l| l.to_ascii_lowercase().contains("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
        if is_chunked {
            Ok(String::from_utf8_lossy(&decode_http_chunked_bytes(body_bytes)).into_owned())
        } else {
            Ok(String::from_utf8_lossy(body_bytes).into_owned())
        }
    }
}

fn decode_http_chunked_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = input;
    loop {
        let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&rest[..crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        rest = &rest[crlf + 2..];
        if rest.len() < size {
            out.extend_from_slice(rest);
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size..];
        if rest.starts_with(b"\r\n") {
            rest = &rest[2..];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_json_object_with_peers_and_validators() {
        let json = r#"{
            "network": "rots-mainnet",
            "peers": [
                "node1.onion:9001",
                "192.168.1.100:9001"
            ],
            "validators": [
                {
                    "onion": "node2.onion:9001",
                    "validator_key": "aabbcc",
                    "weight": 1
                }
            ]
        }"#;

        let peers = PeerDiscovery::parse_peers_response(json).unwrap();
        assert_eq!(peers.len(), 3);
        assert!(peers.contains(&"node1.onion:9001".to_string()));
        assert!(peers.contains(&"192.168.1.100:9001".to_string()));
        assert!(peers.contains(&"node2.onion:9001".to_string()));
    }

    #[test]
    fn test_parse_json_array() {
        let json = r#"["val1.onion:9001", "val2.onion"]"#;
        let peers = PeerDiscovery::parse_peers_response(json).unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0], "val1.onion:9001");
        assert_eq!(peers[1], "val2.onion:9001");
    }

    #[test]
    fn test_parse_plaintext_lines() {
        let txt = "# Lista de validadores\nval1.onion:9001\n\nval2.onion:9002\n";
        let peers = PeerDiscovery::parse_peers_response(txt).unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0], "val1.onion:9001");
        assert_eq!(peers[1], "val2.onion:9002");
    }
}
