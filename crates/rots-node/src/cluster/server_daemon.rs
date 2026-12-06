//! Demonio principal del servidor de nodo validador distribuido.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use fips203::ml_kem_1024;
use rots_consensus_bft::BftEngine;
use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_threshold::dkg::ThresholdKeySet;
use rots_mempool::{Mempool, MempoolConfig};
use rots_network::{NetworkConfig, NetworkServer};
use rots_rpc::{RpcContext, RpcServer};
use rots_staking::{EpochSchedule, StakingPool};
use rots_storage::Database;
use rots_monetary::constants::TOTAL_BLOCKS_CANONICAL;
use rots_types::BlockHeight;

use super::committee::CommitteeManager;
use super::consensus_worker::ConsensusWorker;
use super::genesis::ClusterGenesis;
use super::keys::ClusterKeyManager;
use super::network_handler::{
    is_valid_onion_v3_endpoint, NetworkEventHandler, NetworkEventState,
};
use super::pacemaker_loop::PacemakerLoop;
use super::types::ClusterNodeConfig;

/// Demonio del nodo validador distribuido.
pub struct ServerDaemon;

impl ServerDaemon {
    /// Inicia el demonio del servidor validador con la configuración dada.
    pub async fn run(config: ClusterNodeConfig) -> Result<(), String> {
        let effective_listen_addr = if config.tor_only && !config.listen_addr.ip().is_loopback() {
            std::net::SocketAddr::from(([127, 0, 0, 1], config.listen_addr.port()))
        } else {
            config.listen_addr
        };

        println!("[Rots] Iniciando Nodo Validador Distribuido #{}", config.node_id);
        println!("--------------------------------------------------------------------------------");
        if config.tor_only {
            println!("  • Modo Privacidad:   TOR-ONLY ESTRICTO (anti-fuga de IP activo)");
            Self::ensure_tor_running(&config.data_dir).await;
        }
        println!("  • Escucha P2P:       {}", effective_listen_addr);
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

        // Descubrimiento inicial de peers desde peers.db local, semillas fijas DEFAULT_P2P_SEEDS y URLs opcionales (vía Tor si está activo)
        let mut initial_peers = config.peers.clone();
        let peers_db_path = config.data_dir.join("peers.db");
        if let Ok(contents) = std::fs::read_to_string(&peers_db_path) {
            for line in contents.lines() {
                let p = line.trim();
                if !p.is_empty() && !p.starts_with('#') && !initial_peers.contains(&p.to_string()) {
                    initial_peers.push(p.to_string());
                }
            }
        }
        if initial_peers.is_empty() {
            for &seed in super::types::DEFAULT_P2P_SEEDS {
                if !seed.is_empty() && !initial_peers.contains(&seed.to_string()) {
                    initial_peers.push(seed.to_string());
                }
            }
        }
        for discovery_url in config.all_discovery_urls() {
            let url_clone = discovery_url.clone();
            let tor_only = config.tor_only;
            match tokio::task::spawn_blocking(move || {
                super::discovery::PeerDiscovery::fetch_peers_with_tor(&url_clone, tor_only)
            }).await {
                Ok(Ok(discovered)) => {
                    println!("[Rots Discovery] Descargados {} peer(s) desde {}:", discovered.len(), discovery_url);
                    for p in &discovered {
                        if tor_only && !is_valid_onion_v3_endpoint(p) {
                            continue;
                        }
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
        if config.tor_only {
            initial_peers.retain(|p| is_valid_onion_v3_endpoint(p));
        }

        // 1. Cargar o generar clave del validador
        let keypair = ClusterKeyManager::get_or_create(&config.key_path)?;
        let my_pk_hex = super::hex::hex_encode(keypair.public_key().as_bytes());
        let my_id = hash512(keypair.public_key().as_bytes());
        println!("  • ID Validador:      {}", my_id);

        // 2. Cargar comité de validadores local verificado; si falta o está vacío (solo comentarios),
        // descargarlo automáticamente desde Cloudflare (committee.txt estático o /api/peers vía Tor).
        let allow_unverified_bootstrap = std::env::var("ROTS_ALLOW_UNVERIFIED_CLOUDFLARE_BOOTSTRAP")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let val_set = match CommitteeManager::load_committee(&config.committee_path) {
            Ok(set) if set.validators().len() > 1 || !allow_unverified_bootstrap || config.discovery_url.is_none() => set,
            Ok(single_set) => {
                if let Some(ref disc_url) = config.discovery_url {
                    eprintln!("  ⚠️ [SEGURIDAD] ROTS_ALLOW_UNVERIFIED_CLOUDFLARE_BOOTSTRAP=1 activo (solo desarrollo/testnet).");
                    match Self::try_bootstrap_committee_from_cloudflare_with_tor(disc_url, &config.committee_path, my_id, keypair.public_key().as_bytes(), config.tor_only) {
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
                if Self::is_committee_file_missing_or_empty(&config.committee_path) {
                    if let Some(ref disc_url) = config.discovery_url {
                        println!("  • Comité BFT:        committee.txt vacío o ausente; descargando desde Cloudflare...");
                        match Self::try_download_committee_one_click(
                            disc_url,
                            &config.committee_path,
                            my_id,
                            keypair.public_key().as_bytes(),
                            config.tor_only,
                        ) {
                            Ok(fed_set) => fed_set,
                            Err(err_cf) => {
                                println!("  • Cloudflare Comité: Aviso ({}); inicializando validador soberano local.", err_cf);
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

        // 3. Abrir base de datos, asegurar Génesis y restaurar StakingPool ANTES de inicializar BftEngine
        let db = Database::open(&config.data_dir)
            .map_err(|e| format!("Error al abrir base de datos: {}", e))?;
        let genesis_hash = ClusterGenesis::init_database(&db)?;
        println!("  • Bloque Génesis:    {}", genesis_hash);

        let staking_pool_loaded = match db.load_staking_pool() {
            Ok(Some(persisted)) => {
                println!(
                    "  • Staking Pool:    Restaurado desde disco (Época {}, {} candidatos)",
                    persisted.current_epoch(),
                    persisted.all_candidates().len()
                );
                persisted
            }
            _ => {
                let fresh = StakingPool::new(val_set.clone(), EpochSchedule::default());
                let _ = db.save_staking_pool(&fresh);
                fresh
            }
        };
        let active_committee = staking_pool_loaded.active_committee().clone();
        println!("  • Total validadores: {}", active_committee.total_weight());
        println!("  • Umbral quórum:     {} votos (> 2/3)", active_committee.quorum_threshold());

        let utxo_set = db
            .load_utxo_state_with_wal(BlockHeight::new(TOTAL_BLOCKS_CANONICAL))
            .map_err(|e| format!("Error crítico al cargar estado UTXO (snapshot + WAL): {}", e))?;
        let mempool = Mempool::new(MempoolConfig::default());
        let mut bft_engine = BftEngine::new_with_storage(active_committee.clone(), keypair, db.base_dir())
            .map_err(|e| format!("Error al cargar reglas de seguridad de consenso: {}", e))?;
        if let Some(reward_addr) = config.reward_address {
            bft_engine.set_reward_address(reward_addr);
            println!("  ★ Pago Recompensas:  {}", reward_addr);
        } else {
            println!("  • Pago Recompensas:  ID Validador ({})", my_id);
        }

        // 3b. Configuración persistente de Criptografía por Umbral ML-KEM-1024 + Shamir (sin regeneración efímera)
        Self::init_or_load_threshold_keys_persistent(&mut bft_engine, &active_committee, my_id, db.base_dir())?;

        let account_state = if let Ok(accounts) = db.load_account_snapshot() {
            if !accounts.is_empty() {
                let highest = db.load_metadata().ok().flatten().map(|m| m.highest_height).unwrap_or(BlockHeight::new(0));
                rots_utxo::AccountLedgerState::with_accounts(accounts, highest)
            } else {
                let mut state = rots_utxo::AccountLedgerState::new();
                state.consolidate_from_utxo_set(&utxo_set, BlockHeight::new(0));
                state
            }
        } else {
            let mut state = rots_utxo::AccountLedgerState::new();
            state.consolidate_from_utxo_set(&utxo_set, BlockHeight::new(0));
            state
        };

        let db_arc = Arc::new(Mutex::new(db));
        let utxo_arc = Arc::new(Mutex::new(utxo_set.clone()));
        let mempool_arc = Arc::new(Mutex::new(mempool));
        let staking_pool = Arc::new(Mutex::new(staking_pool_loaded));
        let account_state_arc = Arc::new(Mutex::new(account_state));

        let total_emission_blocks = BlockHeight::new(TOTAL_BLOCKS_CANONICAL);
        let mut worker_inner = ConsensusWorker::new(
            bft_engine,
            Arc::clone(&db_arc),
            Arc::clone(&utxo_arc),
            Arc::clone(&mempool_arc),
            total_emission_blocks,
        );
        worker_inner.set_account_state(Arc::clone(&account_state_arc));
        worker_inner.set_pruning_policy(rots_storage::PruningPolicy::new_31_days());
        worker_inner.set_staking_pool(Arc::clone(&staking_pool));
        worker_inner.set_max_committee_size(64);
        let initial_height = worker_inner.last_committed_height;
        println!(
            "  • Estado BFT:        Altura #{} | Pacemaker {} | Última vista votada: {:?}",
            initial_height,
            worker_inner.engine.pacemaker.current_view(),
            worker_inner.engine.safety.last_voted_view
        );
        let worker = Arc::new(Mutex::new(worker_inner));

        // 4. Configurar e inicializar servidor de red P2P con autenticación mutua vinculada al transcript (cierra C-NET-01).
        // `allowed_committee_ids` queda vacío para permitir que nodos completos observadores externos (usuarios del distribuible)
        // se autentiquen criptográficamente con su clave PQC y sincronicen la cadena; el consenso BFT restringe votos/propuestas al comité.
        let net_config = NetworkConfig {
            listen_addr: effective_listen_addr,
            genesis_hash,
            initial_height,
            ping_interval_secs: 15,
            max_peers: config.max_peers,
            tor_only: config.tor_only,
            require_peer_auth: true,
            allowed_committee_ids: Vec::new(),
        };

        let (server, net_handle, mut event_rx) = NetworkServer::new(net_config, 1024);

        // 5. Tarea en segundo plano para el servidor TCP de red
        tokio::spawn(async move {
            if let Err(e) = server.run().await {
                eprintln!("[P2P Server Error] {}", e);
            }
        });

        // 5b. Provisión autónoma de Servicio Oculto Tor v3 vía puerto de control (SAFECOOKIE/COOKIE/HASHEDPASSWORD)
        let onion_key_path = config.data_dir.join("onion_service.key");
        let saved_onion_key = if onion_key_path.exists() {
            std::fs::read(&onion_key_path)
                .ok()
                .and_then(|raw| ClusterKeyManager::open_secret_bytes(&raw).ok())
                .and_then(|plain| String::from_utf8(plain).ok())
        } else {
            None
        };

        let p2p_target = effective_listen_addr;
        let virtual_p2p_port = effective_listen_addr.port();
        let mut onion_provisioned = false;

        match rots_network::TorControlClient::setup_hidden_service_auto_with_password(
            saved_onion_key.as_deref().map(|s| s.trim()),
            virtual_p2p_port,
            p2p_target,
            config.tor_control_password.as_deref(),
        ).await {
            Ok(onion_info) => {
                onion_provisioned = true;
                let onion_ep = format!("{}:{}", onion_info.onion_address, onion_info.virtual_port);
                println!("  ★ Tor Onion v3:      {}", onion_ep);
                let _ = net_handle.register_known_endpoint(onion_ep.clone()).await;
                if !onion_info.private_key.is_empty() {
                    if let Ok(sealed) = ClusterKeyManager::seal_secret_bytes(onion_info.private_key.as_bytes()) {
                        let _ = rots_storage::AtomicFile::write_atomic_restricted(&onion_key_path, &sealed);
                    }
                }

                // Si hay discovery_url configurado, registrar automáticamente este nodo en Cloudflare (vía Tor si está activo)
                for reg_url in config.all_discovery_urls() {
                    let onion_ep_reg = onion_ep.clone();
                    let val_key_str = my_pk_hex.clone();
                    let tor_only = config.tor_only;
                    tokio::task::spawn_blocking(move || {
                        if let Err(e) = super::discovery::PeerDiscovery::register_peer_with_tor(
                            &reg_url,
                            &onion_ep_reg,
                            Some(&val_key_str),
                            1,
                            tor_only,
                        ) {
                            eprintln!("  • Cloudflare Seed ({}): Aviso: no se pudo registrar automáticamente ({})", reg_url, e);
                        } else {
                            println!("  ★ Cloudflare Seed ({}): Nodo alistado exitosamente en el directorio de red", reg_url);
                        }
                    });
                }
            }
            Err(e) => {
                println!("  • Tor Control:       Pendiente ({}) — el supervisor reintentará automáticamente en segundo plano", e);
            }
        }

        // 6. Conectar a los peers configurados y descubiertos (soporta IP directa, DNS y servicios Tor .onion)
        for peer in &initial_peers {
            let _ = net_handle.register_known_endpoint(peer.clone()).await;
            let _ = net_handle.connect_endpoint(peer.clone()).await;
        }

        let is_running = Arc::new(AtomicBool::new(true));

        // 6a. Supervisor de reconexión periódica para peers iniciales (cubre arranques escalonados y reinicios)
        if !initial_peers.is_empty() {
            let recon_peers = initial_peers.clone();
            let recon_net = net_handle.clone();
            let recon_running = Arc::clone(&is_running);
            let recon_secs = if config.tor_only { 60 } else { 5 };
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(recon_secs));
                interval.tick().await;
                while recon_running.load(Ordering::Relaxed) {
                    interval.tick().await;
                    if !recon_running.load(Ordering::Relaxed) {
                        break;
                    }
                    for peer in &recon_peers {
                        let _ = recon_net.connect_endpoint(peer.clone()).await;
                    }
                }
            });
        }

        // 6b. Supervisor periódico de Hidden Service Tor (si Tor arranca después del nodo o se reinicia)
        if !onion_provisioned {
            let sup_running = Arc::clone(&is_running);
            let sup_key_path = onion_key_path.clone();
            let sup_disc_url = config.discovery_url.clone();
            let sup_pk_hex = my_pk_hex.clone();
            let sup_pw = config.tor_control_password.clone();
            let sup_tor_only = config.tor_only;
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
                interval.tick().await;
                while sup_running.load(Ordering::Relaxed) {
                    interval.tick().await;
                    if !sup_running.load(Ordering::Relaxed) {
                        break;
                    }
                    let saved_key = std::fs::read_to_string(&sup_key_path).ok();
                    if let Ok(onion_info) = rots_network::TorControlClient::setup_hidden_service_auto_with_password(
                        saved_key.as_deref().map(|s| s.trim()),
                        virtual_p2p_port,
                        p2p_target,
                        sup_pw.as_deref(),
                    ).await {
                        println!("  ★ [Supervisor Tor] Servicio Oculto v3 activado: {}:{}", onion_info.onion_address, onion_info.virtual_port);
                        if !onion_info.private_key.is_empty() {
                            if let Ok(sealed) = ClusterKeyManager::seal_secret_bytes(onion_info.private_key.as_bytes()) {
                                let _ = rots_storage::AtomicFile::write_atomic_restricted(&sup_key_path, &sealed);
                            }
                        }
                        if let Some(ref disc_url) = sup_disc_url {
                            let reg_url = disc_url.clone();
                            let onion_ep = format!("{}:{}", onion_info.onion_address, onion_info.virtual_port);
                            let val_key_str = sup_pk_hex.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ = super::discovery::PeerDiscovery::register_peer_with_tor(
                                    &reg_url,
                                    &onion_ep,
                                    Some(&val_key_str),
                                    1,
                                    sup_tor_only,
                                );
                            }).await;
                        }
                        break;
                    }
                }
            });
        }

        // Tarea en segundo plano para refrescar periódicamente nuevos peers y mempool desde Cloudflare (vía Tor si está activo)
        if let Some(discovery_url) = config.discovery_url.clone() {
            let disc_handle = net_handle.clone();
            let disc_running = Arc::clone(&is_running);
            let disc_interval = config.discovery_interval_secs.max(15);
            let known_peers = Arc::new(Mutex::new(initial_peers.clone()));
            let mempool_disc = Arc::clone(&mempool_arc);
            let utxo_disc = Arc::clone(&utxo_arc);
            let db_disc = Arc::clone(&db_arc);
            let tor_only_disc = config.tor_only;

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
                        super::discovery::PeerDiscovery::fetch_peers_with_tor(&url_clone, tor_only_disc)
                    }).await;

                    if let Ok(Ok(new_peers)) = res {
                        let to_connect: Vec<String> = {
                            let mut known = known_peers.lock().unwrap_or_else(|e| e.into_inner());
                            let mut list = Vec::new();
                            for p in new_peers {
                                if tor_only_disc && !is_valid_onion_v3_endpoint(&p) {
                                    continue;
                                }
                                if !known.contains(&p) {
                                    println!("[Rots Discovery] Nuevo validador/peer detectado en Cloudflare: {}. Conectando...", p);
                                    known.push(p.clone());
                                }
                                if !list.contains(&p) {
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
                        super::discovery::PeerDiscovery::fetch_pending_txs_with_tor(&tx_url_clone, tor_only_disc)
                    }).await;

                    if let Ok(Ok(pending_txs)) = tx_res {
                        for p_tx in pending_txs {
                            if let Some(raw_hex) = p_tx.raw_tx {
                                if let Ok(tx_bytes) = super::hex::hex_decode(&raw_hex) {
                                    if let Ok((tx, consumed)) = rots_storage::StorageCodec::decode_transaction(&tx_bytes) {
                                        if consumed != tx_bytes.len() {
                                            continue;
                                        }
                                        let height = {
                                            let db = db_disc.lock().unwrap_or_else(|e| e.into_inner());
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

                                        // SEC-NODE-04: Orden canónico de bloqueo utxo -> mempool para prevenir deadlocks AB-BA
                                        let utxo = utxo_disc.lock().unwrap_or_else(|e| e.into_inner());
                                        let mut mempool = mempool_disc.lock().unwrap_or_else(|e| e.into_inner());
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

        // 7. Si se configuró servidor RPC, iniciarlo en segundo plano (confinar a loopback en tor_only)
        if let Some(mut rpc_addr) = config.rpc_addr {
            if config.tor_only && !rpc_addr.ip().is_loopback() {
                rpc_addr = std::net::SocketAddr::from(([127, 0, 0, 1], rpc_addr.port()));
                println!("  • [Tor-Only] RPC confinado automáticamente a {}", rpc_addr);
            }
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
                account_state: Some(Arc::clone(&account_state_arc)),
                pruning_policy: Some(rots_storage::PruningPolicy::new_31_days()),
                nullifier_set: None,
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
        let view_timeout_ticks = config
            .view_timeout_ticks
            .unwrap_or(if config.tor_only { 6 } else { 3 });

        tokio::spawn(async move {
            PacemakerLoop::run_with_timeout(
                worker_pace,
                net_pace,
                block_time,
                max_rounds,
                view_timeout_ticks,
                run_pace,
            )
            .await;
        });

        println!("--------------------------------------------------------------------------------");
        println!("[Rots] Nodo operativo. Escuchando conexiones y participando en consenso BFT...");
        println!("--------------------------------------------------------------------------------");

        // 8. Bucle principal de despacho de eventos de red + reintento periódico de sincronización
        let mut net_state = NetworkEventState::new(Some(peers_db_path), config.tor_only, &initial_peers);
        let mut sync_retry_interval = tokio::time::interval(std::time::Duration::from_secs(8));
        sync_retry_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        sync_retry_interval.tick().await;
        while is_running.load(Ordering::Relaxed) {
            tokio::select! {
                Some(event) = event_rx.recv() => {
                    NetworkEventHandler::handle_event_with_state(event, &worker, &net_handle, &mut net_state).await;
                }
                _ = sync_retry_interval.tick() => {
                    NetworkEventHandler::poll_pending_sync(&worker, &net_handle, &mut net_state).await;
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

    /// Verifica si un puerto TCP local está escuchando.
    fn is_local_port_open(port: u16) -> bool {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(250)).is_ok()
    }

    /// Copia `tor.exe` y sus bibliotecas `.dll` asociadas a `<carpeta_del_exe>/tor/` si aún no están presentes,
    /// haciendo la carpeta del nodo 100% portable y autocontenida.
    fn stage_tor_runtime_locally(source_tor_exe: &std::path::Path) -> std::path::PathBuf {
        let Ok(exe_path) = std::env::current_exe() else {
            return source_tor_exe.to_path_buf();
        };
        let Some(exe_dir) = exe_path.parent() else {
            return source_tor_exe.to_path_buf();
        };
        let local_tor_dir = exe_dir.join("tor");
        let local_tor_exe = local_tor_dir.join(
            source_tor_exe
                .file_name()
                .unwrap_or_else(|| std::ffi::OsStr::new("tor.exe")),
        );
        if local_tor_exe.exists() {
            return local_tor_exe;
        }
        let Some(src_dir) = source_tor_exe.parent() else {
            return source_tor_exe.to_path_buf();
        };
        if std::fs::create_dir_all(&local_tor_dir).is_err() {
            return source_tor_exe.to_path_buf();
        }
        if std::fs::copy(source_tor_exe, &local_tor_exe).is_err() {
            return source_tor_exe.to_path_buf();
        }
        // Copiar DLLs (libevent, libssl, libcrypto, zlib, etc.) necesarias para que tor.exe sea portable
        if let Ok(entries) = std::fs::read_dir(src_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() {
                    let is_dll = p
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("dll") || e.eq_ignore_ascii_case("so"))
                        .unwrap_or(false);
                    if is_dll {
                        if let Some(name) = p.file_name() {
                            let _ = std::fs::copy(&p, local_tor_dir.join(name));
                        }
                    }
                }
            }
        }
        println!(
            "  ★ Cliente Tor:       Copiado automáticamente a {} (carpeta portable lista)",
            local_tor_dir.display()
        );
        local_tor_exe
    }

    /// Detecta si Tor ya está activo (9051/9151/9050/9150); si no, intenta auto-iniciar
    /// `tor` (Expert Bundle / daemon) o Tor Browser en segundo plano y espera a que abra su puerto.
    async fn ensure_tor_running(data_dir: &std::path::Path) {
        let has_control = Self::is_local_port_open(9051) || Self::is_local_port_open(9151);
        let has_socks = Self::is_local_port_open(9050) || Self::is_local_port_open(9150);
        if has_control && has_socks {
            println!("  • Cliente Tor:       Activo y listo en loopback (ControlPort + SOCKS5)");
            return;
        }

        println!("  • Cliente Tor:       No detectado en 9051/9151. Buscando instalación local...");

        let mut tor_daemon_candidates: Vec<std::path::PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                tor_daemon_candidates.push(dir.join("tor").join("tor.exe"));
                tor_daemon_candidates.push(dir.join("tor.exe"));
                tor_daemon_candidates.push(dir.join("tor").join("tor"));
            }
        }
        tor_daemon_candidates.push(std::path::PathBuf::from("./tor/tor.exe"));
        tor_daemon_candidates.push(std::path::PathBuf::from("./tor.exe"));

        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            tor_daemon_candidates.push(std::path::PathBuf::from(&local_app).join("Tor").join("tor.exe"));
            tor_daemon_candidates.push(
                std::path::PathBuf::from(&local_app)
                    .join("Tor Browser")
                    .join("Browser")
                    .join("TorBrowser")
                    .join("Tor")
                    .join("tor.exe"),
            );
        }
        if let Ok(home) = std::env::var("USERPROFILE") {
            tor_daemon_candidates.push(
                std::path::PathBuf::from(&home)
                    .join("Desktop")
                    .join("Tor Browser")
                    .join("Browser")
                    .join("TorBrowser")
                    .join("Tor")
                    .join("tor.exe"),
            );
            tor_daemon_candidates.push(
                std::path::PathBuf::from(&home)
                    .join("OneDrive")
                    .join("Desktop")
                    .join("Tor Browser")
                    .join("Browser")
                    .join("TorBrowser")
                    .join("Tor")
                    .join("tor.exe"),
            );
        }
        tor_daemon_candidates.push(std::path::PathBuf::from(
            r"C:\Program Files\Tor Browser\Browser\TorBrowser\Tor\tor.exe",
        ));
        tor_daemon_candidates.push(std::path::PathBuf::from(
            r"C:\Program Files (x86)\Tor Browser\Browser\TorBrowser\Tor\tor.exe",
        ));

        // 1. Intentar lanzar daemon `tor` (Expert Bundle o instalado en PATH) con ControlPort 9051 + CookieAuth
        let tor_data_dir = data_dir.join("tor_data");
        let _ = std::fs::create_dir_all(&tor_data_dir);
        let stale_cookie = tor_data_dir.join("control_auth_cookie");
        let _ = std::fs::remove_file(&stale_cookie);
        let mut launched = false;

        for cand in tor_daemon_candidates {
            if cand.exists() {
                let effective_tor = Self::stage_tor_runtime_locally(&cand);
                println!("  • Cliente Tor:       Iniciando daemon Tor desde {}...", effective_tor.display());
                let res = std::process::Command::new(&effective_tor)
                    .arg("--SocksPort")
                    .arg("127.0.0.1:9050")
                    .arg("--ControlPort")
                    .arg("127.0.0.1:9051")
                    .arg("--CookieAuthentication")
                    .arg("1")
                    .arg("--DataDirectory")
                    .arg(&tor_data_dir)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn();
                if res.is_ok() {
                    launched = true;
                    break;
                }
            }
        }

        // 2. Intentar `tor` desde PATH del sistema
        if !launched {
            let res = std::process::Command::new("tor")
                .arg("--SocksPort")
                .arg("127.0.0.1:9050")
                .arg("--ControlPort")
                .arg("127.0.0.1:9051")
                .arg("--CookieAuthentication")
                .arg("1")
                .arg("--DataDirectory")
                .arg(&tor_data_dir)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
            if res.is_ok() {
                println!("  • Cliente Tor:       Iniciando daemon `tor` del sistema...");
                launched = true;
            }
        }

        // 3. Intentar auto-iniciar Tor Browser en rutas comunes de Windows
        if !launched {
            let mut browser_candidates: Vec<std::path::PathBuf> = Vec::new();
            if let Ok(home) = std::env::var("USERPROFILE") {
                browser_candidates.push(std::path::PathBuf::from(&home).join("Desktop").join("Tor Browser").join("Browser").join("firefox.exe"));
                browser_candidates.push(std::path::PathBuf::from(&home).join("OneDrive").join("Desktop").join("Tor Browser").join("Browser").join("firefox.exe"));
            }
            if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
                browser_candidates.push(std::path::PathBuf::from(&local_app).join("Tor Browser").join("Browser").join("firefox.exe"));
            }
            browser_candidates.push(std::path::PathBuf::from(r"C:\Program Files\Tor Browser\Browser\firefox.exe"));
            browser_candidates.push(std::path::PathBuf::from(r"C:\Program Files (x86)\Tor Browser\Browser\firefox.exe"));

            for cand in browser_candidates {
                if cand.exists() {
                    println!("  • Cliente Tor:       Iniciando Tor Browser desde {}...", cand.display());
                    if std::process::Command::new(&cand)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                        .is_ok()
                    {
                        launched = true;
                        break;
                    }
                }
            }
        }

        if launched {
            for _ in 0..40 {
                let ctrl = Self::is_local_port_open(9051) || Self::is_local_port_open(9151);
                let socks = Self::is_local_port_open(9050) || Self::is_local_port_open(9150);
                let cookie_ready = stale_cookie.exists()
                    || Self::is_local_port_open(9151);
                if ctrl && socks && cookie_ready {
                    println!("  ★ Cliente Tor:       Circuitos, ControlPort y proxy SOCKS5 listos.");
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            println!("  • Cliente Tor:       Iniciado en segundo plano; el supervisor conectará en cuanto abra ControlPort + SOCKS5.");
        } else {
            println!("  ⚠️ Cliente Tor:      No se encontró Tor ni Tor Browser instalado.");
            println!("                       Instala Tor Browser o Tor Expert Bundle desde: https://www.torproject.org/download/");
            println!("                       El supervisor reintentará automáticamente en cuanto abras Tor.");
        }
    }

    /// Retorna `true` si el archivo `committee.txt` no existe o solo contiene líneas vacías y comentarios.
    fn is_committee_file_missing_or_empty(path: &std::path::Path) -> bool {
        if !path.exists() {
            return true;
        }
        let Ok(content) = std::fs::read_to_string(path) else {
            return false;
        };
        content
            .lines()
            .map(|l| l.trim().trim_start_matches('\u{feff}'))
            .all(|l| l.is_empty() || l.starts_with('#') || l.starts_with("//"))
    }

    /// Descarga automáticamente `committee.txt` en modo 1-clic:
    /// 1) Intenta `<origen>/committee.txt` en texto plano (ej. `https://rots-rotscorporation.pages.dev/committee.txt`).
    /// 2) Si no existe o está vacío, sincroniza validadores desde `discovery_url` (`/api/peers`).
    fn try_download_committee_one_click(
        discovery_url: &str,
        committee_path: &std::path::Path,
        my_id: Hash512,
        my_pk: &[u8],
        tor_only: bool,
    ) -> Result<rots_consensus_types::ValidatorSet, String> {
        let committee_txt_url = if discovery_url.contains("/api/peers") {
            discovery_url.replace("/api/peers", "/committee.txt")
        } else {
            super::types::DEFAULT_CLOUDFLARE_COMMITTEE_URL.to_string()
        };

        if let Ok(raw_txt) =
            super::discovery::PeerDiscovery::fetch_committee_txt_with_tor(&committee_txt_url, tor_only)
        {
            let tmp_path = committee_path.with_extension("txt.download");
            if let Some(parent) = tmp_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if std::fs::write(&tmp_path, raw_txt.as_bytes()).is_ok() {
                let loaded = CommitteeManager::load_committee(&tmp_path);
                if let Ok(val_set) = loaded {
                    let _ = std::fs::rename(&tmp_path, committee_path).or_else(|_| {
                        std::fs::copy(&tmp_path, committee_path).map(|_| ())
                    });
                    let _ = std::fs::remove_file(&tmp_path);
                    let is_active = val_set.validators().iter().any(|v| v.validator_id == my_id);
                    println!(
                        "  ★ Comité BFT:        Descargado automáticamente desde {} ({} validadores) en {}",
                        committee_txt_url,
                        val_set.validators().len(),
                        committee_path.display()
                    );
                    if is_active {
                        println!("  ★ Rol en el Comité:  Validador Activo (Vota y Propone bloques)");
                    } else {
                        println!("  ℹ Rol en el Comité:  Nodo Completo Observador (Validación y retransmisión)");
                    }
                    return Ok(val_set);
                }
                let _ = std::fs::remove_file(&tmp_path);
            }
        }

        Self::try_bootstrap_committee_from_cloudflare_with_tor(
            discovery_url,
            committee_path,
            my_id,
            my_pk,
            tor_only,
        )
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
        let _ = CommitteeManager::save_committee(path, std::slice::from_ref(&my_info));
        println!("  ⚠️ [Comité BFT] Auto-creado en modo local con tu validador soberano (1/1) en {}", path.display());
        rots_consensus_types::ValidatorSet::new(vec![my_info]).map_err(|err| err.to_string())
    }

    /// Extrae y valida las entradas de validadores descargadas desde Cloudflare.
    /// Exige que la clave pública tenga al menos 1793 bytes (longitud mínima PQC).
    fn parse_committee_from_entries(
        entries: Vec<super::discovery::DiscoveryValidatorEntry>,
    ) -> Vec<rots_consensus_types::ValidatorInfo> {
        let mut validators = Vec::new();

        for entry in entries {
            if let Some(ref key_str) = entry.validator_key {
                let clean = key_str.trim().trim_start_matches("0x");
                if let Ok(pk_bytes) = super::hex::hex_decode(clean) {
                    if pk_bytes.len() >= 1793 {
                        let val_id = hash512(&pk_bytes);
                        let w = entry.weight.unwrap_or(1).max(1);
                        if !validators.iter().any(|v: &rots_consensus_types::ValidatorInfo| v.validator_id == val_id) {
                            validators.push(rots_consensus_types::ValidatorInfo {
                                validator_id: val_id,
                                public_key: pk_bytes,
                                weight: w,
                            });
                        }
                    } else {
                        println!(
                            "  ⚠️ Clave pública de validador incompleta o truncada en Cloudflare (< 1793 bytes), ignorando entrada..."
                        );
                    }
                }
            }
        }

        // Ordenamiento canónico determinista de validadores por validator_id
        validators.sort_by_key(|a| a.validator_id);
        validators
    }

    /// Sincroniza canónicamente el conjunto de validadores federados desde Cloudflare (VULN-13 Opción B).
    fn try_bootstrap_committee_from_cloudflare_with_tor(
        discovery_url: &str,
        path: &std::path::Path,
        my_id: Hash512,
        _my_pk: &[u8],
        tor_only: bool,
    ) -> Result<rots_consensus_types::ValidatorSet, String> {
        let entries = super::discovery::PeerDiscovery::fetch_committee_validators_with_tor(discovery_url, tor_only)?;
        let validators = Self::parse_committee_from_entries(entries);

        if !validators.is_empty() {
            let is_active = validators.iter().any(|v| v.validator_id == my_id);
            let _ = CommitteeManager::save_committee(path, &validators);
            println!(
                "  ★ Comité BFT:        Sincronizado desde Cloudflare ({} validadores federados) en {}",
                validators.len(),
                path.display()
            );
            if is_active {
                println!("  ★ Rol en el Comité:  Validador Activo (Vota y Propone bloques)");
            } else {
                println!("  ℹ Rol en el Comité:  Nodo Completo Observador (Validación y retransmisión)");
            }
            rots_consensus_types::ValidatorSet::new(validators).map_err(|err| err.to_string())
        } else {
            Err("Cloudflare no proveyó suficientes validadores para quórum".into())
        }
    }

    /// Carga o persiste las claves de criptografía por umbral (ML-KEM-1024 + Shamir F_p)
    /// en `base_dir/keys/` con permisos `0600` para sobrevivir a reinicios sin regenerar claves aleatorias.
    pub fn init_or_load_threshold_keys_persistent(
        bft_engine: &mut BftEngine,
        val_set: &rots_consensus_types::ValidatorSet,
        my_id: Hash512,
        base_dir: &std::path::Path,
    ) -> Result<(), String> {
        use fips203::traits::SerDes;
        use rots_crypto_threshold::PrivateShare;

        let keys_dir = base_dir.join("keys");
        let ks_path = keys_dir.join("threshold.keyset");
        let share_path = keys_dir.join("threshold.share");

        let n = val_set.validators().len();
        let t = (val_set.quorum_threshold() as usize).min(n).max(1);

        if ks_path.exists() {
            if let Ok(ks_raw) = std::fs::read(&ks_path) {
                if let Ok(ks) = ThresholdKeySet::from_bytes(&ks_raw) {
                    if ks.total_participants == n && ks.threshold == t {
                        let my_share = if share_path.exists() {
                            std::fs::read(&share_path)
                                .ok()
                                .and_then(|raw| ClusterKeyManager::open_secret_bytes(&raw).ok())
                                .and_then(|plain| PrivateShare::from_bytes(&plain).ok())
                        } else {
                            None
                        };
                        let dk_opt = my_share.as_ref().and_then(|s| {
                            let arr: [u8; 3168] = s.pqc_decaps_key.as_slice().try_into().ok()?;
                            ml_kem_1024::DecapsKey::try_from_bytes(arr).ok()
                        });
                        bft_engine.configure_threshold(ks, my_share, dk_opt);
                        println!(
                            "    Criptografía Umbral: Restaurada desde disco (Umbral: {}/{}, ML-KEM-1024 + Shamir F_p)",
                            t, n
                        );
                        return Ok(());
                    }
                }
            }
        }

        // C-THR-01: En comités multi-nodo (n > 1), JAMÁS generar un ThresholdKeySet aleatorio local
        // desconectado del resto del comité (rompe el descifrado colaborativo). Solo 1/1 genera localmente.
        if n > 1 {
            println!(
                "    Criptografía Umbral: Pendiente de artefactos compartidos del comité ({} y {}); descifrado colaborativo desactivado hasta provisión DKG/cluster-init.",
                ks_path.display(),
                share_path.display()
            );
            return Ok(());
        }

        Self::init_or_load_threshold_keys(bft_engine, val_set, my_id)?;

        if let Some(ref ks) = bft_engine.threshold_key_set {
            let _ = rots_storage::AtomicFile::write_atomic(&ks_path, &ks.to_bytes());
        }
        if let Some(ref share) = bft_engine.my_threshold_share {
            if let Ok(sealed) = ClusterKeyManager::seal_secret_bytes(&share.to_bytes()) {
                let _ = rots_storage::AtomicFile::write_atomic_restricted(&share_path, &sealed);
            }
        }
        Ok(())
    }

    /// Inicializa o configura las claves de criptografía por umbral (ML-KEM-1024 + Shamir F_p) para el comité activo (HALLAZGO-NET-02).
    pub fn init_or_load_threshold_keys(
        bft_engine: &mut BftEngine,
        val_set: &rots_consensus_types::ValidatorSet,
        my_id: Hash512,
    ) -> Result<(), String> {
        let mut rng = rand_core::OsRng;
        Self::init_or_load_threshold_keys_with_rng(bft_engine, val_set, my_id, &mut rng)
    }

    /// Inicializa o configura las claves de criptografía por umbral utilizando el generador de números aleatorios provisto.
    /// Deriva `dk` directamente de `my_share.pqc_decaps_key` (cierra bug de clave ML-KEM desconectada).
    pub fn init_or_load_threshold_keys_with_rng<R: rand_core::RngCore + rand_core::CryptoRng>(
        bft_engine: &mut BftEngine,
        val_set: &rots_consensus_types::ValidatorSet,
        my_id: Hash512,
        rng: &mut R,
    ) -> Result<(), String> {
        use fips203::traits::SerDes;

        let n = val_set.validators().len();
        let t = (val_set.quorum_threshold() as usize).min(n).max(1);

        if n == 1 {
            let (key_set, shares) = ThresholdKeySet::generate(1, 1, rng)
                .map_err(|e| format!("Error al generar ThresholdKeySet (1/1): {}", e))?;
            let my_share = shares
                .into_iter()
                .next()
                .ok_or_else(|| "No se encontró cuota privada para nodo soberano 1/1".to_string())?;
            let arr: [u8; 3168] = my_share
                .pqc_decaps_key
                .as_slice()
                .try_into()
                .map_err(|_| "Longitud inválida de pqc_decaps_key en PrivateShare".to_string())?;
            let dk = ml_kem_1024::DecapsKey::try_from_bytes(arr)
                .map_err(|e| format!("Error al cargar DecapsKey ML-KEM-1024 desde share: {:?}", e))?;

            bft_engine.configure_threshold(key_set, Some(my_share), Some(dk));
        } else {
            let (key_set, shares) = ThresholdKeySet::generate(t, n, rng)
                .map_err(|e| format!("Error al generar ThresholdKeySet ({}/{}): {}", t, n, e))?;

            let mut sorted_validators = val_set.validators().to_vec();
            sorted_validators.sort_by_key(|a| a.validator_id);

            let my_share = if let Some(pos) = sorted_validators.iter().position(|v| v.validator_id == my_id) {
                let participant_id = (pos + 1) as u32;
                shares.into_iter().find(|s| s.participant_id == participant_id)
            } else {
                None
            };

            let dk_opt = my_share.as_ref().and_then(|s| {
                let arr: [u8; 3168] = s.pqc_decaps_key.as_slice().try_into().ok()?;
                ml_kem_1024::DecapsKey::try_from_bytes(arr).ok()
            });

            bft_engine.configure_threshold(key_set, my_share, dk_opt);
        }

        println!("    Criptografía Umbral: Activada (Umbral: {}/{}, ML-KEM-1024 + Shamir F_p)", t, n);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::discovery::DiscoveryValidatorEntry;
    use crate::cluster::hex::hex_encode;

    #[test]
    fn test_parse_committee_from_entries_filters_short_keys() {
        // 1. Clave truncada de 64 bytes (128 hex chars) - e.g. ID en lugar de clave pública
        let short_key = vec![0xaa; 64];
        let short_hex = hex_encode(&short_key);

        // 2. Clave válida ML-DSA-87 de 2592 bytes (5184 hex chars)
        let valid_key = vec![0xbb; 2592];
        let valid_hex = hex_encode(&valid_key);
        let expected_id = hash512(&valid_key);

        let entries = vec![
            DiscoveryValidatorEntry {
                onion: Some("peer1.onion:9001".into()),
                validator_key: Some(short_hex),
                weight: Some(1),
            },
            DiscoveryValidatorEntry {
                onion: Some("peer2.onion:9001".into()),
                validator_key: Some(valid_hex),
                weight: Some(2),
            },
        ];

        let result = ServerDaemon::parse_committee_from_entries(entries);
        assert_eq!(result.len(), 1, "Debe haber filtrado la clave corta (< 1793 bytes)");
        assert_eq!(result[0].validator_id, expected_id);
        assert_eq!(result[0].weight, 2);
        assert_eq!(result[0].public_key, valid_key);
    }

    #[test]
    fn test_init_threshold_keys_solo_node() {
        let mut rng = rand_core::OsRng;
        let kp = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();
        let my_id = hash512(kp.public_key().as_bytes());
        let val_info = rots_consensus_types::ValidatorInfo {
            validator_id: my_id,
            public_key: kp.public_key().as_bytes().to_vec(),
            weight: 1,
        };
        let val_set = rots_consensus_types::ValidatorSet::new(vec![val_info]).unwrap();
        let mut engine = BftEngine::new(val_set.clone(), kp);

        assert!(engine.threshold_key_set.is_none());
        assert!(engine.my_threshold_share.is_none());
        assert!(engine.pqc_decaps_key.is_none());

        ServerDaemon::init_or_load_threshold_keys_with_rng(&mut engine, &val_set, my_id, &mut rng).unwrap();

        assert!(engine.threshold_key_set.is_some());
        let ks = engine.threshold_key_set.as_ref().unwrap();
        assert_eq!(ks.threshold, 1);
        assert_eq!(ks.total_participants, 1);
        assert!(engine.my_threshold_share.is_some());
        assert_eq!(engine.my_threshold_share.as_ref().unwrap().participant_id, 1);
        assert!(engine.pqc_decaps_key.is_some());
    }

    #[test]
    fn test_init_threshold_keys_multi_validator_committee_and_observer() {
        let mut rng = rand_core::OsRng;
        let kp0 = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();
        let kp1 = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();
        let kp2 = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();
        let kp3 = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();

        let v0 = rots_consensus_types::ValidatorInfo {
            validator_id: hash512(kp0.public_key().as_bytes()),
            public_key: kp0.public_key().as_bytes().to_vec(),
            weight: 1,
        };
        let v1 = rots_consensus_types::ValidatorInfo {
            validator_id: hash512(kp1.public_key().as_bytes()),
            public_key: kp1.public_key().as_bytes().to_vec(),
            weight: 1,
        };
        let v2 = rots_consensus_types::ValidatorInfo {
            validator_id: hash512(kp2.public_key().as_bytes()),
            public_key: kp2.public_key().as_bytes().to_vec(),
            weight: 1,
        };
        let v3 = rots_consensus_types::ValidatorInfo {
            validator_id: hash512(kp3.public_key().as_bytes()),
            public_key: kp3.public_key().as_bytes().to_vec(),
            weight: 1,
        };

        let val_set = rots_consensus_types::ValidatorSet::new(vec![v0.clone(), v1.clone(), v2.clone(), v3.clone()]).unwrap();
        assert_eq!(val_set.quorum_threshold(), 3);

        let mut sorted_vals = [v0.clone(), v1.clone(), v2.clone(), v3.clone()];
        sorted_vals.sort_by_key(|a| a.validator_id);

        // Probar cada validador activo dentro del comité
        for (idx, val) in sorted_vals.iter().enumerate() {
            let mut engine = BftEngine::new(val_set.clone(), kp0.clone());
            ServerDaemon::init_or_load_threshold_keys_with_rng(&mut engine, &val_set, val.validator_id, &mut rng).unwrap();

            let ks = engine.threshold_key_set.as_ref().unwrap();
            assert_eq!(ks.threshold, 3);
            assert_eq!(ks.total_participants, 4);
            assert!(engine.my_threshold_share.is_some());
            let share = engine.my_threshold_share.as_ref().unwrap();
            assert_eq!(share.participant_id, (idx + 1) as u32);
            assert!(engine.pqc_decaps_key.is_some());
        }

        // Probar un nodo observador (ID no presente en val_set)
        let observer_kp = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();
        let observer_id = hash512(observer_kp.public_key().as_bytes());
        let mut obs_engine = BftEngine::new(val_set.clone(), observer_kp);

        ServerDaemon::init_or_load_threshold_keys_with_rng(&mut obs_engine, &val_set, observer_id, &mut rng).unwrap();
        let obs_ks = obs_engine.threshold_key_set.as_ref().unwrap();
        assert_eq!(obs_ks.threshold, 3);
        assert_eq!(obs_ks.total_participants, 4);
        assert!(obs_engine.my_threshold_share.is_none(), "Nodo observador no debe tener cuota privada asignada");
        assert!(obs_engine.pqc_decaps_key.is_none(), "Nodo observador no debe tener DecapsKey de umbral");
    }

    #[test]
    fn test_worker_threshold_integration_hallazgo_net_02() {
        let mut rng = rand_core::OsRng;
        let kp0 = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();
        let kp1 = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();
        let id0 = hash512(kp0.public_key().as_bytes());
        let id1 = hash512(kp1.public_key().as_bytes());

        let v0 = rots_consensus_types::ValidatorInfo {
            validator_id: id0,
            public_key: kp0.public_key().as_bytes().to_vec(),
            weight: 1,
        };
        let v1 = rots_consensus_types::ValidatorInfo {
            validator_id: id1,
            public_key: kp1.public_key().as_bytes().to_vec(),
            weight: 1,
        };

        // val_set con 2 validadores, umbral BFT = 2
        let val_set = rots_consensus_types::ValidatorSet::new(vec![v0.clone(), v1.clone()]).unwrap();
        assert_eq!(val_set.quorum_threshold(), 2);

        let engine0 = BftEngine::new(val_set.clone(), kp0.clone());

        // 1. ANTES de inicializar claves de umbral:
        // handle_decryption_share DEBE fallar explícitamente con "Conjunto de claves por umbral no configurado en el nodo"
        let tmp_dir = std::env::temp_dir().join(format!("rots_test_worker_net02_{}", id0));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let db = Database::open(tmp_dir.to_str().unwrap()).unwrap();
        let genesis_hash = ClusterGenesis::init_database(&db).unwrap();
        assert!(!genesis_hash.is_zero());

        let utxo = db.load_utxo_snapshot().unwrap();
        let mempool = Mempool::new(MempoolConfig::default());
        let mut worker0 = ConsensusWorker::new(
            engine0,
            Arc::new(Mutex::new(db)),
            Arc::new(Mutex::new(utxo)),
            Arc::new(Mutex::new(mempool)),
            BlockHeight::new(1000),
        );

        let dummy_share = rots_crypto_threshold::decryption::DecryptionShare {
            participant_id: 1,
            share_value: rots_crypto_threshold::FieldElement::ONE,
            salt: [0u8; 32],
        };
        let uninit_err = worker0.handle_decryption_share(&Hash512::ZERO, dummy_share.clone(), 100);
        assert_eq!(
            uninit_err,
            Err("Conjunto de claves por umbral no configurado en el nodo".into()),
            "Sin inicializar claves por umbral debe devolver el error de diagnóstico NET-02"
        );

        // 2. DESPUÉS de inicializar con ServerDaemon::init_or_load_threshold_keys (HALLAZGO-NET-02 remediado):
        ServerDaemon::init_or_load_threshold_keys_with_rng(&mut worker0.engine, &val_set, id0, &mut rng).unwrap();

        assert!(worker0.engine.threshold_key_set.is_some());
        assert!(worker0.engine.my_threshold_share.is_some());
        assert!(worker0.engine.pqc_decaps_key.is_some());

        // Configurar un UTXO con prueba de propiedad
        let kp_owner = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();
        let recipient_hash = hash512(kp_owner.public_key().as_bytes());
        let op = rots_tx::OutPoint::new(Hash512::ZERO, 0);
        let utxo_entry = rots_utxo::UtxoEntry::new_regular(
            rots_tx::TxOutput::new(rots_types::Amount::from_tokens(10).unwrap(), recipient_hash),
            BlockHeight::new(1),
        );
        worker0.utxo_set.lock().unwrap().insert(op, utxo_entry);

        // Crear una transacción dummy cifrada
        let ks = worker0.engine.threshold_key_set.as_ref().unwrap().clone();
        let dummy_plaintext = b"rots_secret_transaction_payload";
        let ciphertext = rots_crypto_threshold::ThresholdEncryptor::encrypt(&ks, dummy_plaintext, &mut rng).unwrap();
        let payload = rots_mempool::EncryptedTxPayload::Classic(ciphertext.clone());
        let fee = rots_types::Amount::from_tokens(1).unwrap();
        let mut enc_entry = rots_mempool::EncryptedMempoolEntry::new(payload, fee, vec![op], 100);
        let blind_id = enc_entry.blind_id;

        // Prueba de propiedad del outpoint (VULN-05)
        let sig = kp_owner.sign(blind_id.as_bytes()).unwrap();
        let proof = rots_mempool::OutpointOwnershipProof::new(
            op,
            kp_owner.public_key().as_bytes().to_vec(),
            sig.as_bytes().to_vec(),
        );
        enc_entry = enc_entry.with_ownership_proofs(vec![proof]);

        // Inserción en mempool a ciegas: genera y adjunta automáticamente nuestra cuota local
        let res = worker0.insert_encrypted_mempool_tx(enc_entry);
        assert!(res.is_ok());

        // Verificar que nuestra cuota local se generó y agregó
        {
            let mempool = worker0.mempool.lock().unwrap();
            let entry = mempool.get_encrypted(&blind_id).unwrap();
            assert_eq!(entry.decryption_shares.len(), 1);
        }

        // Generar una cuota de descifrado válida para el texto cifrado real con la cuota del nodo 0
        let share0 = worker0.engine.generate_decryption_share(&ciphertext).unwrap();
        // Al procesar share0 para este blind_id, no debe fallar con error de claves no configuradas
        let handle_res = worker0.handle_decryption_share(&blind_id, share0, 100);
        assert!(handle_res.is_ok());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
