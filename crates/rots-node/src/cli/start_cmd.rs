//! Manejador del comando CLI para iniciar el demonio del servidor validador distribuido.

use std::path::PathBuf;

use rots_crypto_hash::Hash512;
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
            match Hash512::parse_address(&reward_str) {
                Ok(addr) => {
                    if addr.is_zero() {
                        eprintln!("Error crítico: La dirección de recompensa no puede ser nula (0x00..00). Abortando.");
                        return;
                    }
                    config.reward_address = Some(addr);
                }
                Err(e) => {
                    eprintln!(
                        "Error crítico: La dirección de recompensa especificada '{}' es inválida ({}). Abortando.",
                        reward_str, e
                    );
                    return;
                }
            }
        }

        // Creamos un Tokio runtime multihilo con pila de 16 MiB por hilo para soportar ML-DSA-87 y STARKs
        let rt = tokio::runtime::Builder::new_multi_thread()
            .thread_stack_size(16 * 1024 * 1024)
            .enable_all()
            .build()
            .expect("Error al inicializar runtime asíncrono Tokio");

        if let Err(e) = rt.block_on(ServerDaemon::run(config)) {
            eprintln!("Error en el demonio del nodo: {}", e);
        }
    }
}
