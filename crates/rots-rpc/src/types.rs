//! Definición de tipos y estructuras para el protocolo JSON-RPC 2.0 de Rots.

use serde::{Deserialize, Serialize};

/// Petición conforme a la especificación estándar JSON-RPC 2.0.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub method: String,
    pub params: Vec<String>,
    pub id: u64,
}

/// Error estándar de JSON-RPC 2.0.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

impl JsonRpcError {
    pub fn parse_error() -> Self {
        Self {
            code: -32700,
            message: "Parse error".into(),
        }
    }

    pub fn invalid_request() -> Self {
        Self {
            code: -32600,
            message: "Invalid Request".into(),
        }
    }

    pub fn method_not_found(method: &str) -> Self {
        Self {
            code: -32601,
            message: format!("Method not found: {}", method),
        }
    }

    pub fn invalid_params(msg: &str) -> Self {
        Self {
            code: -32602,
            message: format!("Invalid params: {}", msg),
        }
    }

    pub fn internal_error(msg: &str) -> Self {
        Self {
            code: -32603,
            message: format!("Internal error: {}", msg),
        }
    }
}

/// Respuesta conforme a la especificación estándar JSON-RPC 2.0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub result: Option<String>,
    pub error: Option<JsonRpcError>,
    pub id: u64,
}

impl JsonRpcResponse {
    pub fn success(id: u64, result_json: String) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            result: Some(result_json),
            error: None,
            id,
        }
    }

    pub fn error(id: u64, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            result: None,
            error: Some(error),
            id,
        }
    }

    /// Serializa la respuesta a una cadena JSON estándar asegurando el escape seguro del error.
    pub fn to_json(&self) -> String {
        if let Some(ref res) = self.result {
            format!(
                "{{\"jsonrpc\":\"2.0\",\"result\":{},\"id\":{}}}",
                res, self.id
            )
        } else if let Some(ref err) = self.error {
            let err_json = serde_json::json!({
                "code": err.code,
                "message": err.message
            });
            format!(
                "{{\"jsonrpc\":\"2.0\",\"error\":{},\"id\":{}}}",
                err_json, self.id
            )
        } else {
            format!("{{\"jsonrpc\":\"2.0\",\"result\":null,\"id\":{}}}", self.id)
        }
    }
}
