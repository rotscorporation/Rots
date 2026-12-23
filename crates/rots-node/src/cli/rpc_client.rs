//! Cliente HTTP JSON-RPC 2.0 con soporte nativo para conexiones directas y enrutamiento por Tor (SOCKS5).
//!
//! Permite la comunicación segura y soberana de la billetera y clientes CLI con nodos ROTS,
//! soportando tanto direcciones IP directas (127.0.0.1:8545) como servicios ocultos Onion v3 (.onion).

use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Dirección por defecto del proxy SOCKS5 local del demonio Tor.
pub const DEFAULT_TOR_SOCKS_PROXY: &str = "127.0.0.1:9050";
/// Dirección secundaria del proxy SOCKS5 cuando se usa Tor Browser abierto.
pub const TOR_BROWSER_SOCKS_PROXY: &str = "127.0.0.1:9150";

/// Cliente RPC para enviar comandos al nodo validador Rots.
pub struct SimpleRpcClient;

impl SimpleRpcClient {
    /// Envía una petición JSON-RPC a una dirección target (SocketAddr, URL http://... o dominio .onion).
    pub async fn call_rpc(
        target_str: &str,
        method: &str,
        params_json: &str,
    ) -> Result<String, String> {
        let (host, port, is_onion) = Self::parse_endpoint(target_str)?;

        // AUD9-M09: Validar `method` contra caracteres de control/comillas/backslashes para evitar inyección JSON.
        if method.is_empty()
            || method
                .bytes()
                .any(|b| b.is_ascii_control() || b == b'"' || b == b'\\')
        {
            return Err("Nombre de método JSON-RPC contiene caracteres inválidos".into());
        }

        let request_body = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"{}\",\"params\":{},\"id\":1}}",
            method, params_json
        );

        let host_header = if host.contains(':') {
            format!("[{}]:{}", host, port)
        } else {
            format!("{}:{}", host, port)
        };

        let http_request = format!(
            "POST / HTTP/1.1\r\n\
            Host: {}\r\n\
            Content-Type: application/json\r\n\
            Content-Length: {}\r\n\
            Connection: close\r\n\
            \r\n\
            {}",
            host_header,
            request_body.len(),
            request_body
        );

        let mut stream = if is_onion {
            // Conexión a través del circuito Tor usando proxy local SOCKS5
            let proxy_addr = Self::detect_tor_proxy().await?;
            println!("[Tor Client] Enrutando petición RPC a través de Tor SOCKS5 ({}) -> {}:{}", proxy_addr, host, port);
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                Self::connect_socks5(proxy_addr, &host, port),
            )
            .await
            .map_err(|_| format!("Timeout conectando vía Tor a {}:{}", host, port))??
        } else {
            // Conexión TCP directa (IP literal o resolución DNS)
            let direct_str = if host.contains(':') {
                format!("[{}]:{}", host, port)
            } else {
                format!("{}:{}", host, port)
            };
            let target_addr: SocketAddr = match direct_str.parse::<SocketAddr>() {
                Ok(addr) => addr,
                Err(_) => {
                    // AUD16-M02: Prohibir estrictamente resolución DNS en clearnet para dominios .onion/.i2p
                    let lower_host = host.to_ascii_lowercase();
                    if lower_host.ends_with(".onion")
                        || lower_host.ends_with(".i2p")
                        || lower_host.contains(".onion.")
                        || lower_host.contains(".i2p.")
                    {
                        return Err(format!(
                            "Resolución DNS clearnet bloqueada para host de red anónima '{}'",
                            host
                        ));
                    }
                    tokio::net::lookup_host((host.as_str(), port))
                        .await
                        .map_err(|e| format!("Error al resolver destino RPC '{}:{}': {}", host, port, e))?
                        .next()
                        .ok_or_else(|| format!("No se encontraron direcciones IP para '{}:{}'", host, port))?
                }
            };

            tokio::time::timeout(
                std::time::Duration::from_secs(15),
                TcpStream::connect(target_addr),
            )
            .await
            .map_err(|_| format!("Timeout conectando al nodo RPC en {}", target_addr))?
            .map_err(|e| format!("No se pudo conectar al nodo RPC en {}: {}", target_addr, e))?
        };

        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            stream.write_all(http_request.as_bytes()),
        )
        .await
        .map_err(|_| "Timeout enviando petición RPC".to_string())?
        .map_err(|e| format!("Error al enviar petición RPC: {}", e))?;

        const MAX_RPC_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            stream.take(MAX_RPC_RESPONSE_BYTES).read_to_end(&mut response),
        )
        .await
        .map_err(|_| "Timeout leyendo respuesta RPC".to_string())?
        .map_err(|e| format!("Error al leer respuesta RPC: {}", e))?;

        let response_str = String::from_utf8_lossy(&response);

        // Extraer cuerpo tras la doble línea en blanco \r\n\r\n o \n\n
        if let Some(pos) = response_str.find("\r\n\r\n") {
            Ok(response_str[pos + 4..].to_string())
        } else if let Some(pos) = response_str.find("\n\n") {
            Ok(response_str[pos + 2..].to_string())
        } else {
            Ok(response_str.to_string())
        }
    }

    /// Detecta el proxy SOCKS5 de Tor disponible (prioriza variable de entorno TOR_PROXY, luego 9050, luego 9150).
    async fn detect_tor_proxy() -> Result<SocketAddr, String> {
        if let Ok(env_proxy) = std::env::var("TOR_PROXY") {
            if let Ok(addr) = env_proxy.parse::<SocketAddr>() {
                return Ok(addr);
            }
        }

        const TOR_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

        // Intento 1: Demonio Tor oficial (puerto 9050)
        let addr_9050: SocketAddr = DEFAULT_TOR_SOCKS_PROXY.parse().unwrap();
        if matches!(
            tokio::time::timeout(TOR_PROBE_TIMEOUT, TcpStream::connect(addr_9050)).await,
            Ok(Ok(_))
        ) {
            return Ok(addr_9050);
        }

        // Intento 2: Tor Browser activo (puerto 9150)
        let addr_9150: SocketAddr = TOR_BROWSER_SOCKS_PROXY.parse().unwrap();
        if matches!(
            tokio::time::timeout(TOR_PROBE_TIMEOUT, TcpStream::connect(addr_9150)).await,
            Ok(Ok(_))
        ) {
            return Ok(addr_9150);
        }

        Err(format!(
            "No se detectó un cliente Tor local en marcha (probados {} y {}).\n\
            Asegúrate de tener el servicio Tor o Tor Browser iniciado para acceder a destinos .onion.",
            DEFAULT_TOR_SOCKS_PROXY, TOR_BROWSER_SOCKS_PROXY
        ))
    }

    /// Parsea una cadena de endpoint (ej. "http://xyz...onion:8545", "127.0.0.1:8545", "[::1]:8545", "xyz.onion").
    /// Rechaza `https://` explícitamente en lugar de degradarlo silenciosamente a HTTP en texto claro.
    pub fn parse_endpoint(endpoint: &str) -> Result<(String, u16, bool), String> {
        let trimmed = endpoint.trim();
        if trimmed.starts_with("https://") {
            return Err(
                "SimpleRpcClient no soporta TLS directo para 'https://'; use un túnel Tor .onion o 'http://' en loopback/túnel cifrado"
                    .into(),
            );
        }
        let without_scheme = trimmed.strip_prefix("http://").unwrap_or(trimmed);
        let authority = without_scheme.split('/').next().unwrap_or("");

        let (host, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
            let end_bracket = rest
                .find(']')
                .ok_or_else(|| "Dirección IPv6 sin corchete de cierre ']'".to_string())?;
            let h = &rest[..end_bracket];
            let after = &rest[end_bracket + 1..];
            let p_opt = if after.is_empty() {
                None
            } else if let Some(p_str) = after.strip_prefix(':') {
                let port_num = p_str
                    .parse::<u16>()
                    .map_err(|e| format!("Puerto RPC inválido '{}': {}", p_str, e))?;
                Some(port_num)
            } else {
                return Err(format!("Endpoint IPv6 inválido '{}'", authority));
            };
            (h.to_string(), p_opt)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            if h.contains(':') {
                // IPv6 sin corchetes ni puerto
                (authority.to_string(), None)
            } else {
                let port_num = p
                    .parse::<u16>()
                    .map_err(|e| format!("Puerto RPC inválido '{}': {}", p, e))?;
                (h.to_string(), Some(port_num))
            }
        } else {
            (authority.to_string(), None)
        };

        let host = host.trim_end_matches('.').to_string();
        if host.is_empty() {
            return Err("Endpoint RPC vacío o no válido".into());
        }
        // AUD9-M09: Rechazar caracteres de control (CR/LF) o espacios para prevenir inyección de cabeceras HTTP.
        if host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err("Host RPC contiene caracteres de control o espacios inválidos".into());
        }

        let is_onion = host.to_ascii_lowercase().ends_with(".onion");
        let port = port_opt.unwrap_or(if is_onion { 80 } else { 8545 });

        Ok((host, port, is_onion))
    }

    /// Implementación de cliente SOCKS5 puro (RFC 1928) sobre Tokio TCP.
    async fn connect_socks5(
        proxy_addr: SocketAddr,
        target_host: &str,
        target_port: u16,
    ) -> Result<TcpStream, String> {
        let mut stream = TcpStream::connect(proxy_addr)
            .await
            .map_err(|e| format!("Fallo al conectar al proxy SOCKS5 Tor en {}: {}", proxy_addr, e))?;

        // 1. Negociación de método de autenticación (0x05 = SOCKS5, 1 método, 0x00 = No Auth)
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| format!("Fallo al enviar saludo SOCKS5: {}", e))?;

        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .await
            .map_err(|e| format!("Fallo al leer respuesta de método SOCKS5: {}", e))?;

        if auth_resp[0] != 0x05 || auth_resp[1] != 0x00 {
            return Err(format!("El proxy SOCKS5 rechazó la sesión anónima: {:?}", auth_resp));
        }

        // 2. Solicitud de conexión CONNECT (CMD=0x01, RSV=0x00, ATYP=0x03 Dominio)
        let host_bytes = target_host.as_bytes();
        if host_bytes.len() > 255 {
            return Err("Nombre de host excede los 255 bytes permitidos por SOCKS5".into());
        }

        let mut req = Vec::with_capacity(7 + host_bytes.len());
        req.push(0x05); // Versión
        req.push(0x01); // Comando CONNECT
        req.push(0x00); // Reservado
        req.push(0x03); // Dirección tipo nombre de dominio
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
        req.extend_from_slice(&target_port.to_be_bytes());

        stream
            .write_all(&req)
            .await
            .map_err(|e| format!("Fallo al enviar solicitud CONNECT SOCKS5: {}", e))?;

        // 3. Respuesta de confirmación del proxy
        let mut resp_header = [0u8; 4];
        stream
            .read_exact(&mut resp_header)
            .await
            .map_err(|e| format!("Fallo al leer respuesta CONNECT de SOCKS5: {}", e))?;

        if resp_header[0] != 0x05 {
            return Err(format!("Versión SOCKS inválida en respuesta: {}", resp_header[0]));
        }

        if resp_header[1] != 0x00 {
            let err_msg = match resp_header[1] {
                0x01 => "Fallo general del servidor proxy SOCKS",
                0x02 => "Conexión rechazada por políticas del proxy",
                0x03 => "Red destino inalcanzable",
                0x04 => "Host destino inalcanzable (verifica que el servicio .onion esté activo)",
                0x05 => "Conexión rechazada por el servidor destino",
                0x06 => "TTL expirado en el circuito",
                0x07 => "Comando SOCKS no soportado",
                0x08 => "Tipo de dirección no soportado",
                _ => "Error desconocido de proxy SOCKS5",
            };
            return Err(format!("Error SOCKS5 al conectar a {}:{}: {} (código 0x{:02x})", target_host, target_port, err_msg, resp_header[1]));
        }

        // Descartar la dirección de enlace BND.ADDR devuelta por el proxy
        match resp_header[3] {
            0x01 => {
                // IPv4: 4 bytes IP + 2 bytes puerto
                let mut discard = [0u8; 6];
                stream.read_exact(&mut discard).await
                    .map_err(|e| format!("Fallo al leer BND.ADDR IPv4: {}", e))?;
            }
            0x03 => {
                // Dominio: 1 byte len + len bytes + 2 bytes puerto
                let mut len_byte = [0u8; 1];
                stream.read_exact(&mut len_byte).await
                    .map_err(|e| format!("Fallo al leer longitud BND.ADDR: {}", e))?;
                let mut discard = vec![0u8; len_byte[0] as usize + 2];
                stream.read_exact(&mut discard).await
                    .map_err(|e| format!("Fallo al leer BND.ADDR dominio: {}", e))?;
            }
            0x04 => {
                // IPv6: 16 bytes IP + 2 bytes puerto
                let mut discard = [0u8; 18];
                stream.read_exact(&mut discard).await
                    .map_err(|e| format!("Fallo al leer BND.ADDR IPv6: {}", e))?;
            }
            _ => return Err("Tipo de dirección de enlace SOCKS5 no reconocido".into()),
        }

        Ok(stream)
    }
}

#[cfg(test)]
mod aud9_rpc_client_tests {
    use super::SimpleRpcClient;

    #[test]
    fn test_aud9_m09_rpc_client_rejects_crlf_host() {
        assert!(SimpleRpcClient::parse_endpoint("http://127.0.0.1:8545").is_ok());
        assert!(
            SimpleRpcClient::parse_endpoint("http://127.0.0.1\r\nX-Injected: 1:8545").is_err(),
            "AUD9-M09: Host con CRLF debe ser rechazado"
        );
        assert!(
            SimpleRpcClient::parse_endpoint("http://evil.host extra:8545").is_err(),
            "AUD9-M09: Host con espacios debe ser rechazado"
        );
    }

    #[test]
    fn test_aud16_m02_onion_trailing_dot_normalized() {
        let onion_56 = "a".repeat(56);
        let endpoint = format!("http://{}.onion.:8545", onion_56);
        let (host, port, is_onion) =
            SimpleRpcClient::parse_endpoint(&endpoint).expect("endpoint .onion. debe parsearse");
        assert!(is_onion, "AUD16-M02: .onion. debe detectarse como is_onion == true");
        assert_eq!(host, format!("{}.onion", onion_56), "AUD16-M02: host no debe conservar punto final");
        assert_eq!(port, 8545);
    }
}
