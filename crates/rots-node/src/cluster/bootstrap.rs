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

        // 2b. Generar un único ThresholdKeySet compartido del comité y distribuir solo su cuota a cada nodo (cierra C-THR-01)
        let threshold_t = ((num_nodes * 2) / 3 + 1).min(num_nodes).max(1);
        let mut rng = rand_core::OsRng;
        let (shared_threshold_ks, shared_threshold_shares) =
            rots_crypto_threshold::dkg::ThresholdKeySet::generate(threshold_t, num_nodes, &mut rng)
                .map_err(|e| format!("Error al generar ThresholdKeySet compartido del comité: {}", e))?;
        let mut sorted_val_ids: Vec<rots_crypto_hash::Hash512> =
            validators.iter().map(|v| v.validator_id).collect();
        sorted_val_ids.sort();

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

            // Persistir ThresholdKeySet compartido y únicamente la cuota privada correspondiente a este nodo
            let keys_dir = data_dir.join("keys");
            let ks_path = keys_dir.join("threshold.keyset");
            let share_path = keys_dir.join("threshold.share");
            rots_storage::AtomicFile::write_atomic(&ks_path, &shared_threshold_ks.to_bytes())
                .map_err(|e| format!("Error escribiendo threshold.keyset para nodo {}: {}", i, e))?;
            if let Some(pos) = sorted_val_ids
                .iter()
                .position(|id| *id == validators[i - 1].validator_id)
            {
                let pid = (pos + 1) as u32;
                if let Some(share) = shared_threshold_shares
                    .iter()
                    .find(|s| s.participant_id == pid)
                {
                    let sealed_share = ClusterKeyManager::seal_secret_bytes(&share.to_bytes())?;
                    rots_storage::AtomicFile::write_atomic_restricted(&share_path, &sealed_share)
                        .map_err(|e| {
                            format!("Error escribiendo threshold.share para nodo {}: {}", i, e)
                        })?;
                }
            }

            // Copiar comité
            fs::copy(&committee_path, &node_committee)
                .map_err(|e| format!("Error al copiar comité a nodo {}: {}", i, e))?;

            // Inicializar base de datos con Génesis
            let db = Database::open(&data_dir)
                .map_err(|e| format!("Error al abrir DB para nodo {}: {}", i, e))?;
            let genesis_hash = ClusterGenesis::init_database(&db)?;
            println!("  • Nodo {}: Génesis hash {}", i, genesis_hash);

            let offset = u16::try_from(i - 1)
                .map_err(|_| format!("Índice de nodo {} excede rango de puertos u16", i))?;
            let port = base_port
                .checked_add(offset)
                .ok_or_else(|| format!("Desbordamiento de puerto P2P para nodo {}", i))?;
            let listen_addr: SocketAddr = format!("0.0.0.0:{}", port)
                .parse()
                .map_err(|e| format!("Error en listen_addr de nodo {}: {}", i, e))?;

            // Construir lista de peers (todos los demás nodos)
            let mut peers = Vec::new();
            for j in 1..=num_nodes {
                if i != j {
                    let peer_offset = u16::try_from(j - 1)
                        .map_err(|_| format!("Índice de peer {} excede rango u16", j))?;
                    let peer_port = base_port
                        .checked_add(peer_offset)
                        .ok_or_else(|| format!("Desbordamiento de puerto P2P para peer {}", j))?;
                    let peer_addr = format!("127.0.0.1:{}", peer_port);
                    peers.push(peer_addr);
                }
            }

            let rpc_port = 8545u16
                .checked_add(offset)
                .ok_or_else(|| format!("Desbordamiento de puerto RPC para nodo {}", i))?;
            // Confinar RPC a loopback por defecto (cierra exposición 0.0.0.0 sin autenticación)
            let rpc_addr: SocketAddr = format!("127.0.0.1:{}", rpc_port).parse().unwrap();

            let config = ClusterNodeConfig {
                node_id: i,
                listen_addr,
                peers,
                data_dir: PathBuf::from("./data"),
                key_path: PathBuf::from("./validator.key"),
                reward_address: None,
                committee_path: PathBuf::from("./committee.txt"),
                block_time_secs: 4,
                rpc_addr: Some(rpc_addr),
                max_peers: 50,
                discovery_url: None,
                discovery_urls: Vec::new(),
                discovery_interval_secs: 300,
                max_rounds: None,
                tor_only: false,
                tor_control_password: None,
                view_timeout_ticks: None,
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
