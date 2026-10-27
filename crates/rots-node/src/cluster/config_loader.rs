//! Cargador y analizador de archivos de configuración para nodos del clúster.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use rots_crypto_hash::Hash512;
use super::hex::hex_decode;
use super::types::ClusterNodeConfig;

/// Analizador de archivos de configuración en formato clave = valor para ROTS.
pub struct ConfigLoader;

impl ConfigLoader {
    /// Carga la configuración desde un archivo de texto en disco.
    pub fn load_from_file(path: &Path) -> Result<ClusterNodeConfig, String> {
        if !path.exists() {
            return Err(format!("El archivo de configuración no existe: {}", path.display()));
        }

        let content = fs::read_to_string(path)
            .map_err(|e| format!("Error al leer configuración {}: {}", path.display(), e))?;
        let content = content.trim_start_matches('\u{feff}');

        let base_dir = path.parent().unwrap_or(Path::new("."));
        let mut config = ClusterNodeConfig::default();

        for line in content.lines() {
            let trimmed = line.trim().trim_start_matches('\u{feff}');
            // Ignorar comentarios y líneas vacías
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }

            let parts: Vec<&str> = trimmed.splitn(2, '=').collect();
            if parts.len() != 2 {
                continue;
            }

            let key = parts[0].trim().to_lowercase();
            let val = parts[1].trim();

            match key.as_str() {
                "node_id" => {
                    if let Ok(id) = val.parse::<usize>() {
                        config.node_id = id;
                    }
                }
                "listen" | "listen_addr" => {
                    let addr: SocketAddr = val
                        .parse()
                        .map_err(|e| format!("Dirección de escucha inválida '{}': {}", val, e))?;
                    config.listen_addr = addr;
                }
                "peer" => {
                    let peer_str = val.trim().to_string();
                    if !peer_str.is_empty() && !config.peers.contains(&peer_str) {
                        config.peers.push(peer_str);
                    }
                }
                "data_dir" => {
                    let p = Path::new(val);
                    config.data_dir = if p.is_relative() {
                        base_dir.join(p)
                    } else {
                        PathBuf::from(val)
                    };
                }
                "validator_key" | "key_path" => {
                    let p = Path::new(val);
                    config.key_path = if p.is_relative() {
                        base_dir.join(p)
                    } else {
                        PathBuf::from(val)
                    };
                }
                "committee_file" | "committee_path" => {
                    let p = Path::new(val);
                    config.committee_path = if p.is_relative() {
                        base_dir.join(p)
                    } else {
                        PathBuf::from(val)
                    };
                }
                "block_time_secs" => {
                    if let Ok(t) = val.parse::<u64>() {
                        config.block_time_secs = t;
                    }
                }
                "rpc_addr" | "rpc" => {
                    if let Ok(addr) = val.parse::<SocketAddr>() {
                        config.rpc_addr = Some(addr);
                    }
                }
                "rpc_port" => {
                    if let Ok(port) = val.parse::<u16>() {
                        let ip = config.rpc_addr.map(|a| a.ip()).unwrap_or_else(|| "127.0.0.1".parse().unwrap());
                        config.rpc_addr = Some(SocketAddr::new(ip, port));
                    }
                }
                "max_peers" => {
                    if let Ok(m) = val.parse::<usize>() {
                        config.max_peers = m;
                    }
                }
                "discovery_url" | "seed_url" | "peer_discovery_url" => {
                    let u = val.trim().to_string();
                    if !u.is_empty() {
                        config.discovery_url = Some(u);
                    }
                }
                "discovery_interval_secs" | "discovery_interval" => {
                    if let Ok(secs) = val.parse::<u64>() {
                        if secs > 0 {
                            config.discovery_interval_secs = secs;
                        }
                    }
                }
                "max_rounds" => {
                    if let Ok(r) = val.parse::<u64>() {
                        if r > 0 {
                            config.max_rounds = Some(r);
                        }
                    }
                }
                "reward_address" | "payout_address" | "miner_address" => {
                    let clean = val.trim().trim_start_matches("0x");
                    if let Ok(bytes) = hex_decode(clean) {
                        if bytes.len() == 64 {
                            let mut arr = [0u8; 64];
                            arr.copy_from_slice(&bytes);
                            config.reward_address = Some(Hash512::from_bytes(arr));
                        }
                    }
                }
                _ => {}
            }
        }

        Ok(config)
    }

    /// Guarda una configuración en disco en formato canónico clave = valor.
    pub fn save_to_file(path: &Path, config: &ClusterNodeConfig) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Error al crear directorio para config: {}", e))?;
        }

        let mut lines = Vec::new();
        lines.push("# Configuración del Nodo Validador Rots".to_string());
        lines.push(format!("node_id = {}", config.node_id));
        lines.push(format!("listen = {}", config.listen_addr));
        for peer in &config.peers {
            lines.push(format!("peer = {}", peer));
        }
        lines.push(format!("data_dir = {}", config.data_dir.display()));
        lines.push(format!("validator_key = {}", config.key_path.display()));
        lines.push(format!("committee_file = {}", config.committee_path.display()));
        lines.push(format!("block_time_secs = {}", config.block_time_secs));
        if let Some(ref rpc) = config.rpc_addr {
            lines.push(format!("rpc_addr = {}", rpc));
        }
        lines.push(format!("max_peers = {}", config.max_peers));
        if let Some(r) = config.max_rounds {
            lines.push(format!("max_rounds = {}", r));
        }

        let content = lines.join("\n") + "\n";
        fs::write(path, content)
            .map_err(|e| format!("Error al escribir archivo {}: {}", path.display(), e))?;

        Ok(())
    }
}
