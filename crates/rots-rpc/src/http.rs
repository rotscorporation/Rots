//! Procesamiento de tramas HTTP 1.1 y soporte de CORS para clientes web y móviles.

use super::methods::{RpcContext, RpcDispatcher};
use super::parser::JsonRpcParser;
use super::types::{JsonRpcError, JsonRpcResponse};

/// Procesador de peticiones HTTP para el protocolo JSON-RPC.
pub struct HttpProcessor;

impl HttpProcessor {
    /// Procesa una petición HTTP pura y retorna la respuesta HTTP completa formateada.
    pub fn process_http_request(http_payload: &str, ctx: &RpcContext) -> String {
        // Manejo de preflight CORS (OPTIONS)
        if http_payload.starts_with("OPTIONS") {
            return Self::build_http_response("200 OK", "text/plain", "");
        }

        // Manejo de peticiones GET de sondeo y estado
        if http_payload.starts_with("GET") {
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
                );
            }

            // Para la raíz "/", entregamos un resumen de bienvenida JSON
            return Self::build_http_response(
                "200 OK",
                "application/json",
                r#"{"service":"Rots JSON-RPC 2.0 Server","docs":"Use POST with JSON-RPC body"}"#,
            );
        }

        // Extraer cuerpo JSON tras la doble línea en blanco \r\n\r\n o \n\n
        let body = if let Some(pos) = http_payload.find("\r\n\r\n") {
            &http_payload[pos + 4..]
        } else if let Some(pos) = http_payload.find("\n\n") {
            &http_payload[pos + 2..]
        } else {
            ""
        };

        if body.trim().is_empty() {
            let resp = JsonRpcResponse::error(0, JsonRpcError::parse_error());
            return Self::build_http_response("400 Bad Request", "application/json", &resp.to_json());
        }

        let rpc_res = match JsonRpcParser::parse_request(body) {
            Ok(req) => RpcDispatcher::dispatch(req, ctx),
            Err(err) => JsonRpcResponse::error(0, err),
        };

        Self::build_http_response("200 OK", "application/json", &rpc_res.to_json())
    }

    fn build_http_response(status: &str, content_type: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: POST, GET, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\nAccess-Control-Allow-Private-Network: true\r\nConnection: close\r\n\r\n{}",
            status,
            content_type,
            body.len(),
            body
        )
    }
}
