//! Manejador del comando CLI para inicialización de la base de datos y bloque Génesis.

use rots_storage::Database;

use crate::cluster::genesis::ClusterGenesis;

pub struct InitCmd;

impl InitCmd {
    pub fn execute(data_dir: &str) {
        println!("[Rots] Inicialización de Base de Datos y Bloque Génesis");
        println!("--------------------------------------------------------------------------------");
        println!("  • Directorio de datos: {data_dir}");
        let db = match Database::open(data_dir) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("Error al abrir base de datos en {data_dir}: {e}");
                return;
            }
        };

        // Usar el mismo constructor de Génesis canónico que ServerDaemon/ClusterBootstrap para evitar GenesisMismatch en P2P
        match ClusterGenesis::init_database(&db) {
            Ok(genesis_hash) => {
                println!("  • Estado:              Inicializado con éxito");
                println!("  • Hash Génesis:        {genesis_hash}");
            }
            Err(e) => {
                eprintln!("  • Error:               {e}");
            }
        }
        println!("--------------------------------------------------------------------------------");
    }
}
