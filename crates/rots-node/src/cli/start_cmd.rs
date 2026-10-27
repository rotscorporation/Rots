//! Manejador del comando CLI para iniciar el demonio del servidor validador distribuido.

use std::path::PathBuf;

use rots_crypto_hash::Hash512;
use crate::cluster::hex::hex_decode;
use crate::cluster::{ClusterNodeConfig, ConfigLoader, ServerDaemon};

pub struct StartCmd;

impl StartCmd {
    pub fn execute(config_path_opt: Option<String>, cli_reward_addr: Option<String>) {
        let path = config_path_opt
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./rots.conf"));

        let mut config = if path.exists() {
            match ConfigLoader::load_from_file(&path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error al cargar configuración desde {}: {}", path.display(), e);
                    return;
                }
            }
        } else {
            println!("No se encontró archivo de configuración en {}. Usando parámetros por defecto...", path.display());
            ClusterNodeConfig::default()
        };

        // Si se suministró dirección de recompensa por CLI o por variable de entorno, anula la del archivo
        let target_reward = cli_reward_addr.or_else(|| std::env::var("ROTS_REWARD_ADDRESS").ok());
        if let Some(reward_str) = target_reward {
            let clean = reward_str.trim().trim_start_matches("0x");
            match hex_decode(clean) {
                Ok(bytes) if bytes.len() == 64 => {
                    let mut arr = [0u8; 64];
                    arr.copy_from_slice(&bytes);
                    config.reward_address = Some(Hash512::from_bytes(arr));
                }
                Ok(bytes) => {
                    eprintln!(
                        "Error crítico: La dirección de recompensa especificada '{}' tiene longitud inválida ({} bytes esperados 64 / 128 caracteres hex). Abortando para evitar pérdida de recompensas.",
                        reward_str,
                        bytes.len()
                    );
                    return;
                }
                Err(e) => {
                    eprintln!(
                        "Error crítico: La dirección de recompensa especificada '{}' no es un hexadecimal válido: {}. Abortando.",
                        reward_str, e
                    );
                    return;
                }
            }
        }

        // Creamos un Tokio runtime multihilo para el demonio
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Error al inicializar runtime asíncrono Tokio");

        if let Err(e) = rt.block_on(ServerDaemon::run(config)) {
            eprintln!("Error en el demonio del nodo: {}", e);
        }
    }
}
