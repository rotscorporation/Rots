//! Demonio principal del servidor de nodo validador distribuido.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rots_consensus_bft::BftEngine;
use rots_crypto_hash::{hash512, Hash512};
use rots_mempool::{Mempool, MempoolConfig};
use rots_network::{NetworkConfig, NetworkServer};
use rots_rpc::{RpcContext, RpcServer};
use rots_staking::{EpochSchedule, StakingPool};
use rots_storage::Database;
use rots_types::BlockHeight;

use super::committee::CommitteeManager;
use super::consensus_worker::ConsensusWorker;
use super::genesis::ClusterGenesis;
use super::keys::ClusterKeyManager;
use super::network_handler::NetworkEventHandler;
use super::pacemaker_loop::PacemakerLoop;
use super::types::ClusterNodeConfig;

/// Demonio del nodo validador distribuido.
pub struct ServerDaemon;

impl ServerDaemon {
    /// Inicia el demonio del servidor validador con la configuración dada.
    pub async fn run(config: ClusterNodeConfig) -> Result<(), String> {
        println!("[Rots] Iniciando Nodo Validador Distribuido #{}", config.node_id);
        println!("--------------------------------------------------------------------------------");
        println!("  • Escucha P2P:       {}", config.listen_addr);
        if let Some(ref rpc) = config.rpc_addr {
            println!("  • Servidor JSON-RPC: http://{}", rpc);
        }
        println!("  • Base de datos:     {}", config.data_dir.display());
        println!("  • Clave validador:   {}", config.key_path.display());
        println!("  • Archivo comité:    {}", config.committee_path.display());
        if let Some(ref url) = config.discovery_url {
            println!("  • Semilla Cloudflare:{}", url);
            println!("  • Refresco discovery:cada {}s", config.discovery_interval_secs);
        }
        println!("  • Peers objetivo:    {} nodo(s)", config.peers.len());
        for peer in &config.peers {
            println!("      → {}", peer);
        }

        // Descubrimiento inicial de peers desde Cloudflare si discovery_url está configurado
        let mut initial_peers = config.peers.clone();
        if let Some(ref discovery_url) = config.discovery_url {
            let url_clone = discovery_url.clone();
            match tokio::task::spawn_blocking(move || {
                super::discovery::PeerDiscovery::fetch_peers(&url_clone)
            }).await {
                Ok(Ok(discovered)) => {
                    println!("[Rots Discovery] Descargados {} peer(s) desde Cloudflare:", discovered.len());
                    for p in &discovered {
                        println!("      ★ {}", p);
                        if !initial_peers.contains(p) {
                            initial_peers.push(p.clone());
                        }
                    }
                }
                Ok(Err(e)) => {
                    println!("[Rots Discovery] Advertencia: No se pudieron descargar peers desde {}: {}. Continuando con peers locales...", discovery_url, e);
                }
                Err(e) => {
                    println!("[Rots Discovery] Error en tarea asíncrona de descubrimiento: {}", e);
                }
            }
        }

        // 1. Cargar o generar clave del validador
        let keypair = ClusterKeyManager::get_or_create(&config.key_path)?;
        let my_id = hash512(keypair.public_key().as_bytes());
        println!("  • ID Validador:      {}", my_id);

        // 2. Cargar comité de validadores (sincroniza automáticamente de Cloudflare si falta o es 1/1, VULN-13 Opción B)
        let val_set = match CommitteeManager::load_committee(&config.committee_path) {
            Ok(set) if set.validators().len() > 1 || config.discovery_url.is_none() => set,
            Ok(single_set) => {
                if let Some(ref disc_url) = config.discovery_url {
                    match Self::try_bootstrap_committee_from_cloudflare(disc_url, &config.committee_path, my_id, keypair.public_key().as_bytes()) {
                        Ok(fed_set) => fed_set,
                        Err(e) => {
                            println!("  • Cloudflare Comité: Aviso de sincronización ({}); manteniendo comité local.", e);
                            single_set
                        }
                    }
                } else {
                    single_set
                }
            }
            Err(e) => {
                if !config.committee_path.exists() {
                    if let Some(ref disc_url) = config.discovery_url {
                        match Self::try_bootstrap_committee_from_cloudflare(disc_url, &config.committee_path, my_id, keypair.public_key().as_bytes()) {
                            Ok(fed_set) => fed_set,
                            Err(err_cf) => {
                                println!("  • Cloudflare Comité: Aviso ({}); inicializando validador soberano.", err_cf);
                                Self::bootstrap_solo_committee(&config.committee_path, my_id, keypair.public_key().as_bytes())?
                            }
                        }
                    } else {
                        Self::bootstrap_solo_committee(&config.committee_path, my_id, keypair.public_key().as_bytes())?
                    }
                } else {
                    return Err(format!("Error en archivo de comité: {}", e));
                }
            }
        };
        println!("  • Total validadores: {}", val_set.total_weight());
        println!("  • Umbral quórum:     {} votos (> 2/3)", val_set.quorum_threshold());

        // 3. Abrir base de datos y asegurar bloque Génesis
        let db = Database::open(config.data_dir.to_str().unwrap())
            .map_err(|e| format!("Error al abrir base de datos: {}", e))?;
        let genesis_hash = ClusterGenesis::init_database(&db)?;
        println!("  • Bloque Génesis:    {}", genesis_hash);

        let utxo_set = db
            .load_utxo_snapshot()
            .map_err(|e| format!("Error crítico al cargar instantánea UTXO: {}", e))?;
        let mempool = Mempool::new(MempoolConfig::default());
        let mut bft_engine = BftEngine::new_with_storage(val_set.clone(), keypair, db.base_dir())
            .map_err(|e| format!("Error al cargar reglas de seguridad de consenso: {}", e))?;
        if let Some(reward_addr) = config.reward_address {
            bft_engine.set_reward_address(reward_addr);
            println!("  ★ Pago Recompensas:  {}", reward_addr);
        } else {
            println!("  • Pago Recompensas:  ID Validador ({})", my_id);
        }

        let db_arc = Arc::new(Mutex::new(db));
        let utxo_arc = Arc::new(Mutex::new(utxo_set));
        let mempool_arc = Arc::new(Mutex::new(mempool));
        let staking_pool = Arc::new(Mutex::new(StakingPool::new(val_set, EpochSchedule::default())));

        let total_emission_blocks = BlockHeight::new(382_665_600);
        let worker = Arc::new(Mutex::new(ConsensusWorker::new(
            bft_engine,
            Arc::clone(&db_arc),
            Arc::clone(&utxo_arc),
            Arc::clone(&mempool_arc),
            total_emission_blocks,
        )));

        // 4. Configurar e inicializar servidor de red P2P
        let net_config = NetworkConfig {
            listen_addr: config.listen_addr,
            genesis_hash,
            initial_height: BlockHeight::GENESIS,
            ping_interval_secs: 15,
            max_peers: config.max_peers,
        };

        let (server, net_handle, mut event_rx) = NetworkServer::new(net_config, 1024);

        // 5. Tarea en segundo plano para el servidor TCP de red
        tokio::spawn(async move {
            if let Err(e) = server.run().await {
                eprintln!("[P2P Server Error] {}", e);
            }
        });

        // 5b. Intento de provisión autónoma de Servicio Oculto Tor v3 vía puerto de control (Tor Browser 9151 o Tor Daemon 9051)
        let onion_key_path = config.data_dir.join("onion_service.key");
        let saved_onion_key = if onion_key_path.exists() {
            std::fs::read_to_string(&onion_key_path).ok()
        } else {
            None
        };

        let p2p_target = config.listen_addr;
        let virtual_p2p_port = config.listen_addr.port();

        match rots_network::TorControlClient::setup_hidden_service_auto(
            saved_onion_key.as_deref().map(|s| s.trim()),
            virtual_p2p_port,
            p2p_target,
        ).await {
            Ok(onion_info) => {
                println!("  ★ Tor Onion v3:      {}:{}", onion_info.onion_address, onion_info.virtual_port);
                if !onion_info.private_key.is_empty() {
                    let _ = std::fs::write(&onion_key_path, &onion_info.private_key);
                }

                // Si hay discovery_url configurado, registrar automáticamente este nodo en Cloudflare
                if let Some(ref disc_url) = config.discovery_url {
                    let reg_url = disc_url.clone();
                    let onion_ep = format!("{}:{}", onion_info.onion_address, onion_info.virtual_port);
                    let val_key_str = my_id.to_string();
                    tokio::task::spawn_blocking(move || {
                        if let Err(e) = super::discovery::PeerDiscovery::register_peer(
                            &reg_url,
                            &onion_ep,
                            Some(&val_key_str),
                            1,
                        ) {
                            eprintln!("  • Cloudflare Seed:   Aviso: no se pudo registrar automáticamente ({})", e);
                        } else {
                            println!("  ★ Cloudflare Seed:   Nodo alistado exitosamente en el directorio de red");
                        }
                    });
                }
            }
            Err(e) => {
                println!("  • Tor Control:       Inactivo ({}) (nodo operando en modo P2P directo o Tor saliente)", e);
            }
        }

        // 6. Conectar a los peers configurados y descubiertos (soporta IP directa, DNS y servicios Tor .onion)
        for peer in &initial_peers {
            let _ = net_handle.connect_endpoint(peer.clone()).await;
        }

        let is_running = Arc::new(AtomicBool::new(true));

        // Tarea en segundo plano para refrescar periódicamente nuevos peers y mempool desde Cloudflare
        if let Some(discovery_url) = config.discovery_url.clone() {
            let disc_handle = net_handle.clone();
            let disc_running = Arc::clone(&is_running);
            let disc_interval = config.discovery_interval_secs.max(15);
            let known_peers = Arc::new(Mutex::new(initial_peers.clone()));
            let mempool_disc = Arc::clone(&mempool_arc);
            let utxo_disc = Arc::clone(&utxo_arc);
            let db_disc = Arc::clone(&db_arc);

            let tx_gateway_url = if discovery_url.contains("/api/peers") {
                discovery_url.replace("/api/peers", "/api/tx")
            } else if discovery_url.ends_with('/') {
                format!("{}api/tx", discovery_url)
            } else {
                format!("{}/api/tx", discovery_url)
            };

            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(disc_interval));
                // Descartar el primer tick inmediato
                interval.tick().await;

                while disc_running.load(Ordering::Relaxed) {
                    interval.tick().await;
                    if !disc_running.load(Ordering::Relaxed) {
                        break;
                    }

                    // 1. Descubrimiento de peers
                    let url_clone = discovery_url.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        super::discovery::PeerDiscovery::fetch_peers(&url_clone)
                    }).await;

                    if let Ok(Ok(new_peers)) = res {
                        let to_connect: Vec<String> = {
                            let mut known = known_peers.lock().unwrap();
                            let mut list = Vec::new();
                            for p in new_peers {
                                if !known.contains(&p) {
                                    println!("[Rots Discovery] Nuevo validador/peer detectado en Cloudflare: {}. Conectando...", p);
                                    known.push(p.clone());
                                    list.push(p);
                                }
                            }
                            list
                        };

                        for p in to_connect {
                            let _ = disc_handle.connect_endpoint(p).await;
                        }
                    }

                    // 2. Sincronización e ingesta de transacciones desde el gateway web de Cloudflare (/api/tx)
                    let tx_url_clone = tx_gateway_url.clone();
                    let tx_res = tokio::task::spawn_blocking(move || {
                        super::discovery::PeerDiscovery::fetch_pending_txs(&tx_url_clone)
                    }).await;

                    if let Ok(Ok(pending_txs)) = tx_res {
                        for p_tx in pending_txs {
                            if let Some(raw_hex) = p_tx.raw_tx {
                                if let Ok(tx_bytes) = super::hex::hex_decode(&raw_hex) {
                                    if let Ok((tx, _)) = rots_storage::StorageCodec::decode_transaction(&tx_bytes) {
                                        let height = {
                                            let db = db_disc.lock().unwrap();
                                            db.load_metadata()
                                                .ok()
                                                .flatten()
                                                .map(|m| m.highest_height)
                                                .unwrap_or(BlockHeight::GENESIS)
                                        };
                                        let now = std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH)
                                            .unwrap_or_default()
                                            .as_secs();

                                        let mut mempool = mempool_disc.lock().unwrap();
                                        let utxo = utxo_disc.lock().unwrap();
                                        let tx_clone = tx.clone();
                                        if mempool.insert(tx, &utxo, height, now).is_ok() {
                                            println!("[Gateway Sync] Transacción importada desde Cloudflare: {}", tx_clone.tx_id());
                                            let disc_net = disc_handle.clone();
                                            tokio::spawn(async move {
                                                let _ = disc_net.broadcast_tx(tx_clone).await;
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }

        // 7. Si se configuró servidor RPC, iniciarlo en segundo plano
        if let Some(rpc_addr) = config.rpc_addr {
            let net_broadcaster = net_handle.clone();
            let tx_broadcaster: rots_rpc::TxBroadcaster = Arc::new(move |tx| {
                let net = net_broadcaster.clone();
                tokio::spawn(async move {
                    if let Err(e) = net.broadcast_tx(tx).await {
                        eprintln!("[GossipTx Broadcast] Error al difundir transacción: {}", e);
                    }
                });
            });

            let rpc_ctx = RpcContext {
                chain_id: "rots-mainnet-1".into(),
                db: Arc::clone(&db_arc),
                utxo_set: Arc::clone(&utxo_arc),
                mempool: Arc::clone(&mempool_arc),
                staking_pool: Arc::clone(&staking_pool),
                tx_broadcaster: Some(tx_broadcaster),
            };
            let rpc_server = RpcServer::new(rpc_addr, rpc_ctx);
            let rpc_running = Arc::clone(&is_running);
            tokio::spawn(async move {
                let _ = rpc_server.run(rpc_running).await;
            });
        }

        // 8. Bucle del Pacemaker
        let worker_pace = Arc::clone(&worker);
        let net_pace = net_handle.clone();
        let run_pace = Arc::clone(&is_running);
        let block_time = config.block_time_secs;
        let max_rounds = config.max_rounds;

        tokio::spawn(async move {
            PacemakerLoop::run(worker_pace, net_pace, block_time, max_rounds, run_pace).await;
        });

        println!("--------------------------------------------------------------------------------");
        println!("[Rots] Nodo operativo. Escuchando conexiones y participando en consenso BFT...");
        println!("--------------------------------------------------------------------------------");

        // 8. Bucle principal de despacho de eventos de red
        while is_running.load(Ordering::Relaxed) {
            tokio::select! {
                Some(event) = event_rx.recv() => {
                    NetworkEventHandler::handle_event(event, &worker, &net_handle).await;
                }
                _ = tokio::signal::ctrl_c() => {
                    println!("\n[Rots] Señal de interrupción recibida (Ctrl+C). Apagando nodo validador ordenadamente...");
                    is_running.store(false, Ordering::Relaxed);
                    break;
                }
            }
        }

        println!("[Rots] Nodo validador finalizado. Todos los bloques y estados están sincronizados en disco.");
        Ok(())
    }

    /// Inicializa un comité soberano local de 1 solo validador (modo desarrollo).
    fn bootstrap_solo_committee(
        path: &std::path::Path,
        my_id: Hash512,
        my_pk: &[u8],
    ) -> Result<rots_consensus_types::ValidatorSet, String> {
        let my_info = rots_consensus_types::ValidatorInfo {
            validator_id: my_id,
            public_key: my_pk.to_vec(),
            weight: 1,
        };
        let _ = CommitteeManager::save_committee(path, &[my_info.clone()]);
        println!("  ⚠️ [Comité BFT] Auto-creado en modo local con tu validador soberano (1/1) en {}", path.display());
        rots_consensus_types::ValidatorSet::new(vec![my_info]).map_err(|err| err.to_string())
    }

    /// Sincroniza dinámicamente el conjunto de validadores federados desde Cloudflare (VULN-13 Opción B).
    fn try_bootstrap_committee_from_cloudflare(
        discovery_url: &str,
        path: &std::path::Path,
        my_id: Hash512,
        my_pk: &[u8],
    ) -> Result<rots_consensus_types::ValidatorSet, String> {
        let entries = super::discovery::PeerDiscovery::fetch_committee_validators(discovery_url)?;
        let mut validators = Vec::new();

        for entry in entries {
            if let Some(ref key_str) = entry.validator_key {
                let clean = key_str.trim().trim_start_matches("0x");
                if let Ok(pk_bytes) = super::hex::hex_decode(clean) {
                    if pk_bytes.len() >= 32 {
                        let val_id = hash512(&pk_bytes);
                        let w = entry.weight.unwrap_or(1).max(1);
                        if !validators.iter().any(|v: &rots_consensus_types::ValidatorInfo| v.validator_id == val_id) {
                            validators.push(rots_consensus_types::ValidatorInfo {
                                validator_id: val_id,
                                public_key: pk_bytes,
                                weight: w,
                            });
                        }
                    }
                }
            }
        }

        // Asegurar que nuestro propio validador forme parte del comité
        if !validators.iter().any(|v| v.validator_id == my_id) {
            validators.push(rots_consensus_types::ValidatorInfo {
                validator_id: my_id,
                public_key: my_pk.to_vec(),
                weight: 1,
            });
        }

        if validators.len() > 1 {
            let _ = CommitteeManager::save_committee(path, &validators);
            println!(
                "  ★ Comité BFT:        Sincronizado desde Cloudflare ({} validadores federados) en {}",
                validators.len(),
                path.display()
            );
            rots_consensus_types::ValidatorSet::new(validators).map_err(|err| err.to_string())
        } else {
            Err("Cloudflare no proveyó suficientes validadores para quórum".into())
        }
    }
}
