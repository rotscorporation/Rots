//! Manejador del comando CLI para generar la estructura completa de un clúster de validadores.

use std::path::PathBuf;

use crate::cluster::ClusterBootstrap;

pub struct ClusterInitCmd;

impl ClusterInitCmd {
    pub fn execute(num_nodes: usize, base_dir: &str, base_port: u16) {
        let path = PathBuf::from(base_dir);
        if let Err(e) = ClusterBootstrap::bootstrap_cluster(&path, num_nodes, base_port) {
            eprintln!("Error al inicializar el clúster: {}", e);
        }
    }
}
