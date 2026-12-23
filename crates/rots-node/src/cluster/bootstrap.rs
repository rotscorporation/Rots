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
                    let share_plain = share.to_zeroizing_bytes();
                    let sealed_share =
                        zeroize::Zeroizing::new(ClusterKeyManager::seal_secret_bytes(&share_plain)?);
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

            let local_mode = std::env::var("ROTS_CLUSTER_LOCAL")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

            let offset = u16::try_from(i - 1)
                .map_err(|_| format!("Índice de nodo {} excede rango de puertos u16", i))?;
            let port = base_port
                .checked_add(offset)
                .ok_or_else(|| format!("Desbordamiento de puerto P2P para nodo {}", i))?;
            let listen_addr: SocketAddr = if local_mode {
                format!("0.0.0.0:{}", port)
            } else {
                format!("127.0.0.1:{}", port)
            }
            .parse()
            .map_err(|e| format!("Error en listen_addr de nodo {}: {}", i, e))?;

            // En modo estándar (Tor .onion + Cloudflare), los nodos se descubren automáticamente por `.onion`
            // vía Cloudflare `/api/peers` (sin exponer IPs ni peers localhost). En modo local (`ROTS_CLUSTER_LOCAL=1`),
            // se conectan directamente por 127.0.0.1.
            let mut peers = Vec::new();
            if local_mode {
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
                discovery_url: if local_mode {
                    None
                } else {
                    Some(super::types::DEFAULT_CLOUDFLARE_DISCOVERY_URL.to_string())
                },
                discovery_urls: Vec::new(),
                discovery_interval_secs: if local_mode { 300 } else { 60 },
                max_rounds: None,
                tor_only: !local_mode,
                i2p_only: false,
                i2p_enabled: false,
                i2p_sam_addr: None,
                tor_control_password: None,
                view_timeout_ticks: None,
            };

            ConfigLoader::save_to_file(&conf_path, &config)?;

            // ALTA-13: Generar también `rots-docker.conf` compatible con `docker-compose.yml`
            let mut docker_peers = Vec::with_capacity(num_nodes.saturating_sub(1));
            for j in 1..=num_nodes {
                if i != j {
                    if let (Ok(po), Ok(host_octet)) = (u16::try_from(j - 1), u8::try_from(j + 1)) {
                        if let Some(pp) = base_port.checked_add(po) {
                            docker_peers.push(format!("172.28.0.{}:{}", host_octet, pp));
                        }
                    }
                }
            }
            let docker_config = ClusterNodeConfig {
                node_id: i,
                listen_addr: format!("0.0.0.0:{}", port).parse().unwrap(),
                peers: docker_peers,
                data_dir: PathBuf::from("/rots/data"),
                key_path: PathBuf::from("/rots/config/validator.key"),
                reward_address: None,
                committee_path: PathBuf::from("/rots/config/committee.txt"),
                block_time_secs: 4,
                rpc_addr: Some(format!("0.0.0.0:{}", rpc_port).parse().unwrap()),
                max_peers: 50,
                discovery_url: None,
                discovery_urls: Vec::new(),
                discovery_interval_secs: 300,
                max_rounds: None,
                tor_only: false,
                i2p_only: false,
                i2p_enabled: false,
                i2p_sam_addr: None,
                tor_control_password: None,
                view_timeout_ticks: None,
            };
            ConfigLoader::save_to_file(&node_dir.join("rots-docker.conf"), &docker_config)?;
            configs.push(config);
        }

        let local_mode = std::env::var("ROTS_CLUSTER_LOCAL")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        if !local_mode {
            println!("  ★ Configuración Tor: Todos los rots.conf configurados automáticamente (tor_only = true + Cloudflare discovery).");
            Self::auto_publish_committee_to_cloudflare(&committee_path, base_dir);
        }

        println!("--------------------------------------------------------------------------------");
        println!("  • Estado: Clúster inicializado exitosamente con {} nodos redundantes.", num_nodes);
        println!("--------------------------------------------------------------------------------");

        Ok(configs)
    }

    /// Copia `committee.txt` (solo claves públicas) a `distribuible/committee.txt` y
    /// `deploy/cloudflare-pages/committee.txt`, y ejecuta el despliegue automático a Cloudflare Pages con `wrangler`.
    fn auto_publish_committee_to_cloudflare(committee_path: &Path, base_dir: &Path) {
        let mut roots: Vec<PathBuf> = Vec::new();
        if let Ok(cwd) = std::env::current_dir() {
            roots.push(cwd);
        }
        if let Some(parent) = base_dir.parent() {
            let p = if parent.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                parent.to_path_buf()
            };
            if !roots.contains(&p) {
                roots.push(p);
            }
        }

        // 1. Actualizar distribuible/committee.txt si existe la carpeta
        for root in &roots {
            let dist_dir = root.join("distribuible");
            if dist_dir.is_dir() {
                let dst = dist_dir.join("committee.txt");
                if fs::copy(committee_path, &dst).is_ok() {
                    println!("  ★ Distribuible:      committee.txt actualizado en {}", dst.display());
                }
                break;
            }
        }

        // 2. Copiar a deploy/cloudflare-pages/committee.txt y desplegar con wrangler
        let mut cf_dir_found: Option<PathBuf> = None;
        for root in &roots {
            let cf_dir = root.join("deploy").join("cloudflare-pages");
            if cf_dir.is_dir() {
                cf_dir_found = Some(cf_dir);
                break;
            }
        }

        let Some(cf_dir) = cf_dir_found else {
            println!("  • Cloudflare Pages:  No se encontró deploy/cloudflare-pages en este directorio; omitiendo publicación automática.");
            return;
        };

        let cf_committee = cf_dir.join("committee.txt");
        if let Err(e) = fs::copy(committee_path, &cf_committee) {
            eprintln!("  ⚠️ Cloudflare Pages: No se pudo copiar committee.txt a {}: {}", cf_committee.display(), e);
            return;
        }
        println!("  ★ Cloudflare Pages:  committee.txt copiado a {}", cf_committee.display());
        println!("  • Cloudflare Pages:  Publicando automáticamente en https://rots-rotscorporation.pages.dev ...");

        let deploy_res = if cfg!(windows) {
            std::process::Command::new("cmd")
                .args([
                    "/C",
                    "wrangler",
                    "pages",
                    "deploy",
                    ".",
                    "--project-name",
                    "rots-rotscorporation",
                    "--commit-dirty=true",
                ])
                .env_remove("ROTS_KEY_PASSPHRASE")
                .current_dir(&cf_dir)
                .status()
        } else {
            std::process::Command::new("wrangler")
                .args([
                    "pages",
                    "deploy",
                    ".",
                    "--project-name",
                    "rots-rotscorporation",
                    "--commit-dirty=true",
                ])
                .env_remove("ROTS_KEY_PASSPHRASE")
                .current_dir(&cf_dir)
                .status()
        };

        match deploy_res {
            Ok(status) if status.success() => {
                println!("  ★ Cloudflare Pages:  committee.txt publicado en producción exitosamente.");
            }
            Ok(status) => {
                eprintln!(
                    "  ⚠️ Cloudflare Pages: wrangler finalizó con código {:?}. Verifica tu sesión con `wrangler login`.",
                    status.code()
                );
            }
            Err(e) => {
                eprintln!(
                    "  ⚠️ Cloudflare Pages: No se pudo ejecutar wrangler ({}). Instálalo o inicia sesión con `wrangler login`.",
                    e
                );
            }
        }
    }
}
