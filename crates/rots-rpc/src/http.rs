//! Procesamiento de tramas HTTP 1.1, autenticación Bearer en tiempo constante y CORS configurable.

use super::methods::{RpcContext, RpcDispatcher};
use super::parser::JsonRpcParser;
use super::types::{JsonRpcError, JsonRpcResponse};

/// Configuración HTTP de seguridad para el servidor JSON-RPC.
#[derive(Clone, Debug)]
pub struct RpcHttpConfig {
    /// Token Bearer opcional exigido en cabecera `Authorization: Bearer <token>`.
    pub auth_token: Option<String>,
    /// Origen CORS permitido explícitamente (p. ej. `"http://localhost:3000"`).
    /// Si es `None`, no se emite `Access-Control-Allow-Origin: *` (previene acceso desde sitios arbitrarios).
    pub cors_allowed_origin: Option<String>,
    /// Lista explícita de cabeceras `Host` permitidas (case-insensitive, AUD16-A04).
    pub allowed_hosts: Vec<String>,
    /// Indica si el bind es loopback (`localhost`, `127.0.0.1`, `[::1]`, AUD16-A04).
    pub is_loopback: bool,
}

impl Default for RpcHttpConfig {
    fn default() -> Self {
        Self {
            auth_token: None,
            cors_allowed_origin: None,
            allowed_hosts: Vec::new(),
            is_loopback: true,
        }
    }
}

/// Procesador de peticiones HTTP para el protocolo JSON-RPC.
pub struct HttpProcessor;

impl HttpProcessor {
    /// Procesa una petición HTTP con configuración estricta por defecto (sin CORS wildcard).
    pub fn process_http_request(http_payload: &str, ctx: &RpcContext) -> String {
        Self::process_http_request_with_config(http_payload, ctx, &RpcHttpConfig::default())
    }

    /// Procesa una petición HTTP aplicando validación `Host` anti-DNS-Rebinding, `Content-Type`,
    /// autenticación Bearer y CORS indicado.
    pub fn process_http_request_with_config(
        http_payload: &str,
        ctx: &RpcContext,
        cfg: &RpcHttpConfig,
    ) -> String {
        // AUD9-B09: Separar cabeceras y cuerpo por el delimitador más temprano (`\r\n\r\n` vs `\n\n`).
        let crlf_pos = http_payload.find("\r\n\r\n").map(|p| (p, 4usize));
        let lf_pos = http_payload.find("\n\n").map(|p| (p, 2usize));
        let (headers, body) = match (crlf_pos, lf_pos) {
            (Some((p1, l1)), Some((p2, l2))) => {
                let (p, l) = if p1 <= p2 { (p1, l1) } else { (p2, l2) };
                (&http_payload[..p], &http_payload[p + l..])
            }
            (Some((p, l)), None) | (None, Some((p, l))) => (&http_payload[..p], &http_payload[p + l..]),
            (None, None) => (http_payload, ""),
        };

        // AUD16-A04: Validar cabecera `Host` (rechazar duplicados RFC 9112 §3.2 y bloquear DNS Rebinding).
        let mut host_header: Option<&str> = None;
        for line in headers.lines().skip(1) {
            if let Some((key, val)) = line.split_once(':') {
                if key.trim().eq_ignore_ascii_case("host") {
                    if host_header.is_some() {
                        return Self::build_http_response(
                            "400 Bad Request",
                            "text/plain",
                            "Bad Request: duplicate Host header",
                            cfg,
                        );
                    }
                    host_header = Some(val.trim());
                }
            }
        }
        if let Some(host) = host_header {
            if !Self::is_allowed_host(host, cfg) {
                return Self::build_http_response(
                    "403 Forbidden",
                    "text/plain",
                    "Forbidden: invalid Host header",
                    cfg,
                );
            }
        }

        // Manejo de preflight CORS (OPTIONS)
        if http_payload.starts_with("OPTIONS ") {
            return Self::build_http_response("200 OK", "text/plain", "", cfg);
        }

        // Manejo de peticiones GET de sondeo y estado
        if http_payload.starts_with("GET ") {
            let path = http_payload
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");

            if path == "/health" || path == "/ping" {
                return Self::build_http_response(
                    "200 OK",
                    "application/json",
                    r#"{"status":"healthy","protocol":"Rots"}"#,
                    cfg,
                );
            }

            return Self::build_http_response(
                "200 OK",
                "application/json",
                r#"{"service":"Rots JSON-RPC 2.0 Server","docs":"Use POST with JSON-RPC body"}"#,
                cfg,
            );
        }

        // M-14: Exigir verbo POST para peticiones JSON-RPC (405 Method Not Allowed para otros métodos)
        if !http_payload.starts_with("POST ") {
            return Self::build_http_response(
                "405 Method Not Allowed",
                "text/plain",
                "Method Not Allowed",
                cfg,
            );
        }

        // Autenticación Bearer en tiempo constante si está habilitada
        if let Some(ref expected_token) = cfg.auth_token {
            if !Self::verify_bearer_token(headers, expected_token) {
                return Self::build_http_response(
                    "401 Unauthorized",
                    "application/json",
                    r#"{"jsonrpc":"2.0","error":{"code":-32001,"message":"Unauthorized"},"id":0}"#,
                    cfg,
                );
            }
        }

        // AUD16-A04: Exigir `Content-Type: application/json` (permitiendo parámetros como `; charset=utf-8`).
        if !Self::has_json_content_type(headers) {
            return Self::build_http_response(
                "415 Unsupported Media Type",
                "text/plain",
                "Unsupported Media Type: expected application/json",
                cfg,
            );
        }

        if body.trim().is_empty() {
            let resp = JsonRpcResponse::error(0, JsonRpcError::parse_error());
            return Self::build_http_response(
                "400 Bad Request",
                "application/json",
                &resp.to_json(),
                cfg,
            );
        }

        let rpc_res = match JsonRpcParser::parse_request(body) {
            Ok(req) => RpcDispatcher::dispatch(req, ctx),
            Err(err) => JsonRpcResponse::error(0, err),
        };

        Self::build_http_response("200 OK", "application/json", &rpc_res.to_json(), cfg)
    }

    pub(crate) fn extract_header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
        for line in headers.lines().skip(1) {
            if let Some((key, val)) = line.split_once(':') {
                if key.trim().eq_ignore_ascii_case(name) {
                    return Some(val.trim());
                }
            }
        }
        None
    }

    pub(crate) fn is_allowed_host(host: &str, cfg: &RpcHttpConfig) -> bool {
        let host = host.trim();
        if host.is_empty() || host.contains(char::is_whitespace) || host.contains('/') {
            return false;
        }
        if !cfg.allowed_hosts.is_empty() {
            if cfg
                .allowed_hosts
                .iter()
                .any(|allowed| allowed.trim().eq_ignore_ascii_case(host))
            {
                return true;
            }
            return cfg.is_loopback && Self::is_loopback_host(host);
        }
        if cfg.is_loopback {
            return Self::is_loopback_host(host);
        }
        true
    }

    fn is_loopback_host(host: &str) -> bool {
        if let Some(rest) = host.strip_prefix('[') {
            if let Some((addr, after)) = rest.split_once(']') {
                if !addr.eq_ignore_ascii_case("::1") {
                    return false;
                }
                return after.is_empty()
                    || after
                        .strip_prefix(':')
                        .map(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                        .unwrap_or(false);
            }
            return false;
        }
        let (hostname, port_opt) = match host.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (host, None),
        };
        if let Some(port) = port_opt {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        hostname.eq_ignore_ascii_case("localhost") || hostname == "127.0.0.1"
    }

    fn has_json_content_type(headers: &str) -> bool {
        let Some(val) = Self::extract_header(headers, "content-type") else {
            return false;
        };
        let media_type = val.split(';').next().unwrap_or("").trim();
        media_type.eq_ignore_ascii_case("application/json")
    }

    pub(crate) fn verify_bearer_token(headers: &str, expected: &str) -> bool {
        for line in headers.lines().skip(1) {
            if let Some((key, val)) = line.split_once(':') {
                if key.trim().eq_ignore_ascii_case("authorization") {
                    let v = val.trim();
                    if let Some(provided) = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")) {
                        return constant_time_str_eq(provided.trim(), expected);
                    }
                }
            }
        }
        false
    }

    fn build_http_response(
        status: &str,
        content_type: &str,
        body: &str,
        cfg: &RpcHttpConfig,
    ) -> String {
        let cors_headers = match &cfg.cors_allowed_origin {
            Some(origin) if !origin.contains('\r') && !origin.contains('\n') => format!(
                "Access-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Methods: POST, GET, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\nVary: Origin\r\n",
                origin
            ),
            _ => String::new(),
        };
        format!(
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
            status,
            content_type,
            body.len(),
            cors_headers,
            body
        )
    }
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    // M-14 / R2-B06: Comparar digests BLAKE3-256 de longitud fija (32 B) en tiempo constante con barrera black_box
    let ha = rots_crypto_hash::hash256(a.as_bytes());
    let hb = rots_crypto_hash::hash256(b.as_bytes());
    let mut diff = 0u8;
    for (&x, &y) in ha.as_bytes().iter().zip(hb.as_bytes().iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0 && a.len() == b.len()
}
