//! Descubridor de pares y validadores desde un directorio HTTP/HTTPS (Cloudflare Pages / Workers).
//!
//! Permite que los nodos validadores descarguen dinámicamente la lista de nodos pares activos
//! (.onion o IP) sin necesidad de editar manualmente los archivos de configuración con cada nuevo participante.

use serde::Deserialize;
use std::time::Duration;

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
        let response = ureq::get(url)
            .timeout(Duration::from_secs(10))
            .set("User-Agent", "Rots-Node-Discovery/1.0")
            .call()
            .map_err(|e| format!("Fallo en petición HTTP a {}: {}", url, e))?;

        let body = response
            .into_string()
            .map_err(|e| format!("Error al leer cuerpo de respuesta desde {}: {}", url, e))?;

        Self::parse_peers_response(&body)
    }

    /// Descarga las transacciones pendientes difundidas a través del portal Cloudflare Pages (/api/tx).
    pub fn fetch_pending_txs(tx_url: &str) -> Result<Vec<DiscoveryPendingTx>, String> {
        let response = ureq::get(tx_url)
            .timeout(Duration::from_secs(10))
            .set("User-Agent", "Rots-Node-Discovery/1.0")
            .call()
            .map_err(|e| format!("Fallo en petición HTTP a {}: {}", tx_url, e))?;

        let body = response
            .into_string()
            .map_err(|e| format!("Error al leer cuerpo de respuesta desde {}: {}", tx_url, e))?;

        if let Ok(payload) = serde_json::from_str::<DiscoveryTxPayload>(&body) {
            if let Some(txs) = payload.transactions {
                return Ok(txs);
            }
        }
        Ok(Vec::new())
    }

    /// Descarga los validadores registrados desde la URL de descubrimiento para sincronizar el comité BFT génesis (Opción B).
    pub fn fetch_committee_validators(url: &str) -> Result<Vec<DiscoveryValidatorEntry>, String> {
        let response = ureq::get(url)
            .timeout(Duration::from_secs(10))
            .set("User-Agent", "Rots-Node-Discovery/1.0")
            .call()
            .map_err(|e| format!("Fallo en petición HTTP a {}: {}", url, e))?;

        let body = response
            .into_string()
            .map_err(|e| format!("Error al leer cuerpo de respuesta desde {}: {}", url, e))?;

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
        let payload = serde_json::json!({
            "onion": onion,
            "validator_key": validator_key.unwrap_or(""),
            "weight": weight
        });

        let response = ureq::post(url)
            .timeout(Duration::from_secs(10))
            .set("User-Agent", "Rots-Node-Discovery/1.0")
            .set("Content-Type", "application/json")
            .send_json(payload)
            .map_err(|e| format!("Fallo en petición POST de registro a {}: {}", url, e))?;

        if response.status() >= 200 && response.status() < 300 {
            Ok(())
        } else {
            Err(format!("Error HTTP al registrar nodo (código {})", response.status()))
        }
    }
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
