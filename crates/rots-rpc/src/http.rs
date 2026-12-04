//! Procesamiento de tramas HTTP 1.1, autenticación Bearer en tiempo constante y CORS configurable.

use super::methods::{RpcContext, RpcDispatcher};
use super::parser::JsonRpcParser;
use super::types::{JsonRpcError, JsonRpcResponse};

/// Configuración HTTP de seguridad para el servidor JSON-RPC.
#[derive(Clone, Debug, Default)]
pub struct RpcHttpConfig {
    /// Token Bearer opcional exigido en cabecera `Authorization: Bearer <token>`.
    pub auth_token: Option<String>,
    /// Origen CORS permitido explícitamente (p. ej. `"http://localhost:3000"`).
    /// Si es `None`, no se emite `Access-Control-Allow-Origin: *` (previene acceso desde sitios arbitrarios).
    pub cors_allowed_origin: Option<String>,
}

/// Procesador de peticiones HTTP para el protocolo JSON-RPC.
pub struct HttpProcessor;

impl HttpProcessor {
    /// Procesa una petición HTTP con configuración estricta por defecto (sin CORS wildcard).
    pub fn process_http_request(http_payload: &str, ctx: &RpcContext) -> String {
        Self::process_http_request_with_config(http_payload, ctx, &RpcHttpConfig::default())
    }

    /// Procesa una petición HTTP aplicando la política de autenticación Bearer y CORS indicada.
    pub fn process_http_request_with_config(
        http_payload: &str,
        ctx: &RpcContext,
        cfg: &RpcHttpConfig,
    ) -> String {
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

        // Separar cabeceras y cuerpo
        let (headers, body) = if let Some(pos) = http_payload.find("\r\n\r\n") {
            (&http_payload[..pos], &http_payload[pos + 4..])
        } else if let Some(pos) = http_payload.find("\n\n") {
            (&http_payload[..pos], &http_payload[pos + 2..])
        } else {
            (http_payload, "")
        };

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

    fn verify_bearer_token(headers: &str, expected: &str) -> bool {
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
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let max_len = ab.len().max(bb.len());
    let mut diff: usize = ab.len() ^ bb.len();
    for i in 0..max_len {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}
