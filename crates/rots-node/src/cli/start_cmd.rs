//! Manejador del comando CLI para iniciar el demonio del servidor validador distribuido.

use std::path::PathBuf;

use crate::cluster::{ClusterNodeConfig, ConfigLoader, ServerDaemon};

pub struct StartCmd;

impl StartCmd {
    pub fn execute(config_path_opt: Option<String>) {
        let path = config_path_opt
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./rots.conf"));

        let config = if path.exists() {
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
