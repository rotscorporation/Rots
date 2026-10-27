//! Inicializador de clúster distribuido multi-servidor (bootstrap).

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use rots_consensus_types::ValidatorInfo;
use rots_crypto_hash::hash512;
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_storage::Database;

use super::committee::CommitteeManager;
use super::config_loader::ConfigLoader;
use super::genesis::ClusterGenesis;
use super::keys::ClusterKeyManager;
use super::types::ClusterNodeConfig;

/// Orquestador para inicializar configuraciones, claves y génesis de un clúster de N validadores.
pub struct ClusterBootstrap;

impl ClusterBootstrap {
    /// Inicializa un clúster completo con N validadores en `base_dir`.
    /// Genera los pares de claves post-cuánticas, el descriptor del comité,
    /// las configuraciones individuales de red y el bloque Génesis.
    pub fn bootstrap_cluster(
        base_dir: &Path,
        num_nodes: usize,
        base_port: u16,
    ) -> Result<Vec<ClusterNodeConfig>, String> {
        if num_nodes < 4 {
            return Err("Un clúster BFT con tolerancia a fallos bizantinos requiere al menos 4 nodos (3f + 1)".into());
        }

        fs::create_dir_all(base_dir)
            .map_err(|e| format!("Error al crear directorio base {}: {}", base_dir.display(), e))?;

        println!("[Rots] Inicializando Clúster Distribuido de {} Nodos", num_nodes);
        println!("--------------------------------------------------------------------------------");
        println!("  • Directorio base:     {}", base_dir.display());
        println!("  • Puerto base P2P:     {}", base_port);
        println!("  • Tolerancia a fallos: f = {} servidor(es) caídos o bizantinos", (num_nodes - 1) / 3);

        // 1. Generar pares de claves para cada nodo
        let mut keypairs = Vec::with_capacity(num_nodes);
        let mut validators = Vec::with_capacity(num_nodes);

        for i in 1..=num_nodes {
            let kp = MlDsa87KeyPair::generate()
                .map_err(|e| format!("Error al generar clave para nodo {}: {}", i, e))?;
            let pk_bytes = kp.public_key().as_bytes().to_vec();
            let validator_id = hash512(&pk_bytes);

            validators.push(ValidatorInfo {
                validator_id,
                public_key: pk_bytes,
                weight: 1,
            });
            keypairs.push(kp);
        }

        // 2. Guardar el archivo de comité global
        let committee_path = base_dir.join("committee.txt");
        CommitteeManager::save_committee(&committee_path, &validators)?;
        println!("  • Archivo de comité:   {}", committee_path.display());

        // 3. Crear directorios y configuraciones para cada nodo
        let mut configs = Vec::with_capacity(num_nodes);

        for i in 1..=num_nodes {
            let node_dir = base_dir.join(format!("node{}", i));
            let data_dir = node_dir.join("data");
            let key_path = node_dir.join("validator.key");
            let node_committee = node_dir.join("committee.txt");
            let conf_path = node_dir.join("rots.conf");

            fs::create_dir_all(&data_dir)
                .map_err(|e| format!("Error al crear data_dir para nodo {}: {}", i, e))?;

            // Guardar clave privada
            ClusterKeyManager::save_keypair(&key_path, &keypairs[i - 1])?;

            // Copiar comité
            fs::copy(&committee_path, &node_committee)
                .map_err(|e| format!("Error al copiar comité a nodo {}: {}", i, e))?;

            // Inicializar base de datos con Génesis
            let db = Database::open(data_dir.to_str().unwrap())
                .map_err(|e| format!("Error al abrir DB para nodo {}: {}", i, e))?;
            let genesis_hash = ClusterGenesis::init_database(&db)?;
            println!("  • Nodo {}: Génesis hash {}", i, genesis_hash);

            let port = base_port + (i as u16) - 1;
            let listen_addr: SocketAddr = format!("0.0.0.0:{}", port)
                .parse()
                .map_err(|e| format!("Error en listen_addr de nodo {}: {}", i, e))?;

            // Construir lista de peers (todos los demás nodos)
            let mut peers = Vec::new();
            for j in 1..=num_nodes {
                if i != j {
                    let peer_port = base_port + (j as u16) - 1;
                    let peer_addr = format!("127.0.0.1:{}", peer_port);
                    peers.push(peer_addr);
                }
            }

            let rpc_port = 8545 + (i as u16) - 1;
            let rpc_addr: SocketAddr = format!("0.0.0.0:{}", rpc_port).parse().unwrap();

            let config = ClusterNodeConfig {
                node_id: i,
                listen_addr,
                peers,
                data_dir: PathBuf::from("./data"),
                key_path: PathBuf::from("./validator.key"),
                reward_address: None,
                committee_path: PathBuf::from("./committee.txt"),
                block_time_secs: 5,
                rpc_addr: Some(rpc_addr),
                max_peers: 50,
                discovery_url: None,
                discovery_interval_secs: 300,
                max_rounds: None,
            };

            ConfigLoader::save_to_file(&conf_path, &config)?;
            configs.push(config);
        }

        println!("--------------------------------------------------------------------------------");
        println!("  • Estado: Clúster inicializado exitosamente con {} nodos redundantes.", num_nodes);
        println!("--------------------------------------------------------------------------------");

        Ok(configs)
    }
}
