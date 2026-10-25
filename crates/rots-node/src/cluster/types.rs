//! Tipos y estructuras de configuración para el clúster multi-servidor de ROTS.

use std::net::SocketAddr;
use std::path::PathBuf;

/// Configuración operativa para un nodo validador distribuido en un clúster multi-servidor.
#[derive(Clone, Debug)]
pub struct ClusterNodeConfig {
    /// Identificador numérico del nodo dentro del clúster (ej. 1, 2, 3, 4).
    pub node_id: usize,
    /// Dirección de escucha TCP para el protocolo P2P (ej. 0.0.0.0:9001).
    pub listen_addr: SocketAddr,
    /// Direcciones de los nodos pares (peers) a los que conectarse.
    pub peers: Vec<SocketAddr>,
    /// Ruta al directorio local de la base de datos de la cadena de bloques.
    pub data_dir: PathBuf,
    /// Ruta al archivo que contiene la clave privada del validador (ML-DSA-87).
    pub key_path: PathBuf,
    /// Ruta al archivo descriptor del comité de validadores del clúster.
    pub committee_path: PathBuf,
    /// Intervalo de tiempo objetivo por bloque en segundos (ej. 5 segundos optimizado para Tor y P2P global).
    pub block_time_secs: u64,
    /// Dirección opcional para el servidor API JSON-RPC 2.0 (ej. 127.0.0.1:8545).
    pub rpc_addr: Option<SocketAddr>,
    /// Límite máximo de peers concurrentes conectados a nivel P2P.
    pub max_peers: usize,
    /// Número máximo de rondas a ejecutar (None para ejecución continua como daemon).
    pub max_rounds: Option<u64>,
}

impl Default for ClusterNodeConfig {
    fn default() -> Self {
        Self {
            node_id: 1,
            listen_addr: "0.0.0.0:9001".parse().unwrap(),
            peers: Vec::new(),
            data_dir: PathBuf::from("./rots_data_node1"),
            key_path: PathBuf::from("./rots_data_node1/validator.key"),
            committee_path: PathBuf::from("./rots_data_node1/committee.txt"),
            block_time_secs: 5,
            rpc_addr: Some("127.0.0.1:8545".parse().unwrap()),
            max_peers: 50,
            max_rounds: None,
        }
    }
}
