//! Analizador sintáctico determinista y formal de JSON-RPC 2.0 basado en serde_json.

use serde_json::Value;

use super::types::{JsonRpcError, JsonRpcRequest};

/// Analizador de cadenas JSON para peticiones RPC conforme al estándar JSON-RPC 2.0.
pub struct JsonRpcParser;

impl JsonRpcParser {
    /// Parsea una cadena JSON recibida y la convierte en una estructura `JsonRpcRequest`.
    ///
    /// Valida formalmente la estructura conforme a la especificación JSON-RPC 2.0 mediante `serde_json`:
    /// - JSON sintácticamente válido (evita Parse error -32700).
    /// - Campo "jsonrpc" estrictamente igual a "2.0" (evita Invalid Request -32600).
    /// - Campo "method" presente y de tipo cadena de texto no vacía.
    /// - Campo "params" parseado de forma estructurada sin sufrir inyecciones ni colisiones con subcadenas ("method" en parámetros, comillas escapadas, etc.).
    /// - Campo "id" numérico o alfanumérico.
    pub fn parse_request(json: &str) -> Result<JsonRpcRequest, JsonRpcError> {
        let clean = json.trim();
        if clean.is_empty() {
            return Err(JsonRpcError::parse_error());
        }

        // 1. Análisis sintáctico formal del árbol JSON (RFC 8259)
        let root: Value = serde_json::from_str(clean).map_err(|_| JsonRpcError::parse_error())?;

        // 2. La especificación JSON-RPC 2.0 exige que una petición sea un objeto
        let obj = root.as_object().ok_or_else(JsonRpcError::invalid_request)?;

        // 3. Validación estricta de versión: "jsonrpc": "2.0"
        match obj.get("jsonrpc") {
            Some(Value::String(ver)) if ver == "2.0" => {}
            _ => return Err(JsonRpcError::invalid_request()),
        }

        // 4. Extracción y validación del método
        let method = match obj.get("method") {
            Some(Value::String(m)) if !m.is_empty() => m.clone(),
            _ => return Err(JsonRpcError::invalid_request()),
        };

        // 5. Extracción segura del identificador
        let id = match obj.get("id") {
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
            Some(Value::String(s)) => s.parse::<u64>().unwrap_or(0),
            Some(Value::Null) | None => 0,
            _ => 0,
        };

        // 6. Extracción estructurada de parámetros (AUD5-A06: cota estricta anti-OOM en cardinalidad)
        const MAX_RPC_PARAMS: usize = 64;
        let params = match obj.get("params") {
            Some(Value::Array(arr)) => {
                if arr.len() > MAX_RPC_PARAMS {
                    return Err(JsonRpcError::invalid_params(
                        "Demasiados parámetros en el array 'params' (máximo 64)",
                    ));
                }
                let mut items = Vec::with_capacity(arr.len());
                for val in arr {
                    match val {
                        Value::String(s) => items.push(s.clone()),
                        Value::Number(n) => items.push(n.to_string()),
                        Value::Bool(b) => items.push(b.to_string()),
                        Value::Null => items.push("null".to_string()),
                        other @ (Value::Array(_) | Value::Object(_)) => {
                            items.push(serde_json::to_string(other).unwrap_or_default());
                        }
                    }
                }
                items
            }
            Some(Value::Object(_)) => {
                return Err(JsonRpcError::invalid_params(
                    "Los parámetros nombrados (objeto JSON) no están soportados; envíe un arreglo posicional en 'params'",
                ));
            }
            Some(Value::Null) | None => Vec::new(),
            Some(_) => {
                return Err(JsonRpcError::invalid_params(
                    "El campo 'params' debe ser un arreglo posicional",
                ));
            }
        };

        Ok(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            method,
            params,
            id,
        })
    }
}

#[cfg(test)]
mod aud5_parser_tests {
    use super::*;

    #[test]
    fn test_aud5_a06_rejects_excessive_params_array_anti_oom() {
        let many = vec!["0"; 100].join(",");
        let body = format!(r#"{{"jsonrpc":"2.0","method":"rots_blockNumber","params":[{many}],"id":1}}"#);
        let err = JsonRpcParser::parse_request(&body).unwrap_err();
        assert_eq!(err.code, -32602);
    }

    #[test]
    fn test_aud17_b05_rejects_named_object_params() {
        let body = r#"{"jsonrpc":"2.0","method":"rots_getBalance","params":{"address":"abc","height":1},"id":2}"#;
        let err = JsonRpcParser::parse_request(body).unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("arreglo posicional"));
    }
}
