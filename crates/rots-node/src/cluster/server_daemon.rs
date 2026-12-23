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
    is_valid_i2p_b32_endpoint, is_valid_onion_v3_endpoint, NetworkEventHandler, NetworkEventState,
};
use super::pacemaker_loop::PacemakerLoop;
use super::types::ClusterNodeConfig;

/// Demonio del nodo validador distribuido.
pub struct ServerDaemon;

impl ServerDaemon {
    /// Inicia el demonio del servidor validador con la configuración dada.
    pub async fn run(config: ClusterNodeConfig) -> Result<(), String> {
        if config.tor_only && config.i2p_only {
            return Err(
                "Configuración inválida: tor_only e i2p_only no pueden estar activos simultáneamente (usa i2p_enabled = true para modo híbrido)."
                    .into(),
            );
        }

        let effective_listen_addr = if (config.tor_only || config.i2p_only) && !config.listen_addr.ip().is_loopback() {
            std::net::SocketAddr::from(([127, 0, 0, 1], config.listen_addr.port()))
        } else {
            config.listen_addr
        };

        let mut effective_i2p_enabled = config.i2p_only
            || config.i2p_enabled
            || (!config.tor_only && config.peers.iter().any(|p| is_valid_i2p_b32_endpoint(p)));

        println!("[Rots] Iniciando Nodo Validador Distribuido #{}", config.node_id);
        println!("--------------------------------------------------------------------------------");
        if config.tor_only {
            println!("  • Modo Privacidad:   TOR-ONLY ESTRICTO (anti-fuga de IP activo)");
            Self::ensure_tor_running(&config.data_dir).await;
        } else if config.i2p_only {
            println!("  • Modo Privacidad:   I2P-ONLY ESTRICTO (anti-fuga de IP activo vía SAMv3)");
            Self::ensure_i2pd_running(&config.data_dir, config.i2p_sam_addr.as_deref()).await;
        } else if effective_i2p_enabled {
            println!("  • Modo Privacidad:   HÍBRIDO (I2P SAMv3 + Directo/Tor)");
            Self::ensure_i2pd_running(&config.data_dir, config.i2p_sam_addr.as_deref()).await;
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
        const MAX_PEERS_DB_INITIAL_LOAD: usize = 128;
        if let Ok(contents) = std::fs::read_to_string(&peers_db_path) {
            let mut loaded = 0usize;
            for line in contents.lines() {
                if loaded >= MAX_PEERS_DB_INITIAL_LOAD {
                    break;
                }
                let p = line.trim();
                if !p.is_empty()
                    && !p.starts_with('#')
                    && rots_network::PeerConnector::is_valid_pex_endpoint(p)
                    && !initial_peers.contains(&p.to_string())
                {
                    initial_peers.push(p.to_string());
                    loaded += 1;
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
        if config.i2p_only {
            if !config.all_discovery_urls().is_empty() {
                println!(
                    "[Rots Discovery] Modo i2p_only activo: omitiendo discovery HTTP clearnet para evitar fuga de IP; usando peers .b32.i2p locales y PEX."
                );
            }
            initial_peers.retain(|p| is_valid_i2p_b32_endpoint(p));
        } else {
            for discovery_url in config.all_discovery_urls() {
                let url_clone = discovery_url.clone();
                let tor_only = config.tor_only;
                match tokio::task::spawn_blocking(move || {
                    super::discovery::PeerDiscovery::fetch_peers_with_tor(&url_clone, tor_only)
                }).await {
                    Ok(Ok(discovered)) => {
                        println!("[Rots Discovery] Descargados {} peer(s) desde {}:", discovered.len(), discovery_url);
                        for p in discovered.iter().take(64) {
                            if tor_only {
                                if !is_valid_onion_v3_endpoint(p) {
                                    continue;
                                }
                            } else if !rots_network::PeerConnector::is_valid_pex_endpoint(p) {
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
            } else if !effective_i2p_enabled
                && initial_peers.iter().any(|p| is_valid_i2p_b32_endpoint(p))
            {
                effective_i2p_enabled = true;
                Self::ensure_i2pd_running(&config.data_dir, config.i2p_sam_addr.as_deref()).await;
            }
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
        let expected_committee_hash = std::env::var("ROTS_EXPECTED_COMMITTEE_HASH")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let val_set = match CommitteeManager::load_committee_with_raw_bytes(&config.committee_path) {
            Ok((set, raw_local))
                if set.validators().len() > 1
                    || !allow_unverified_bootstrap
                    || expected_committee_hash.is_some()
                    || config.discovery_url.is_none()
                    || config.i2p_only =>
            {
                // R2-C07 / ALTA-03: Validar ROTS_EXPECTED_COMMITTEE_HASH sobre los mismos bytes parseados (cero TOCTOU)
                if let Some(ref expected_hash) = expected_committee_hash {
                    let local_hash = rots_crypto_hash::hash512(&raw_local).to_hex();
                    if !expected_hash.trim().eq_ignore_ascii_case(&local_hash) {
                        return Err(format!(
                            "Seguridad BFT (C-11): hash de committee.txt local ({local_hash}) no coincide con ROTS_EXPECTED_COMMITTEE_HASH"
                        ));
                    }
                }
                set
            }
            Ok((single_set, _)) => {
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
                    if let Some(ref disc_url) = config.discovery_url.as_ref().filter(|_| !config.i2p_only) {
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
                                // ALTA-06: Jamás hacer fallback silencioso a comité solo 1/1 si C-11 está activo
                                // (ROTS_EXPECTED_COMMITTEE_HASH definido o sin opt-in explícito de desarrollo).
                                if expected_committee_hash.is_some() || !allow_unverified_bootstrap {
                                    return Err(format!(
                                        "Seguridad BFT (C-11): fallo obteniendo comité verificado ({err_cf}); arranque abortado (fail-closed)"
                                    ));
                                }
                                println!("  • Cloudflare Comité: Aviso ({}); inicializando validador soberano local.", err_cf);
                                Self::bootstrap_solo_committee(&config.committee_path, my_id, keypair.public_key().as_bytes())?
                            }
                        }
                    } else if expected_committee_hash.is_some() || !allow_unverified_bootstrap {
                        return Err(
                            "Seguridad BFT (C-11 / ALTA-03): committee.txt ausente o vacío sin bootstrap verificado (fail-closed; defina committee.txt o ROTS_ALLOW_UNVERIFIED_CLOUDFLARE_BOOTSTRAP=1 solo en desarrollo)".into(),
                        );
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

        let staking_pool_loaded = Self::load_or_init_staking_pool(&db, &val_set)?;
        let active_committee = staking_pool_loaded.active_committee().clone();
        println!("  • Total validadores: {}", active_committee.total_weight());
        println!("  • Umbral quórum:     {} votos (> 2/3)", active_committee.quorum_threshold());

        // AUD5-C01: Cargar ShardControlState ANTES de restaurar UTXO/WAL de Shard 0 para usar
        // `active_shards` y `anchored_roots` reales tras reinicios multi-shard.
        let persisted_shard_state_boot = db
            .load_shard_control_state()
            .map_err(|e| format!("Error crítico al cargar ShardControlState: {}", e))?;
        let boot_active_shards = persisted_shard_state_boot
            .as_ref()
            .map(|s| s.active_shards.max(1))
            .unwrap_or(1);
        let mut restored_anchored_roots: std::collections::HashMap<
            (rots_consensus_types::ShardId, BlockHeight),
            Hash512,
        > = std::collections::HashMap::new();
        if boot_active_shards > 1 {
            // AUD9-M17: Carga O(1) desde `anchored_roots.bin`; solo escanear 1..=max_h como migración única si no existe.
            if let Ok(Some(cached_roots)) = db.load_anchored_receipts_roots() {
                restored_anchored_roots = cached_roots;
            } else {
                let max_h = db
                    .load_metadata()
                    .ok()
                    .flatten()
                    .map(|m| m.highest_height.as_u64())
                    .unwrap_or(0);
                for h in 1..=max_h {
                    let bh = BlockHeight::new(h);
                    if let Ok(blk) = db.get_block_by_height(bh) {
                        // AUD6-A02: Incluir outgoing_receipts_root de Shard 0 (BEACON) para reinicio multi-shard
                        if !blk.header.outgoing_receipts_root.is_zero() {
                            restored_anchored_roots.insert(
                                (rots_consensus_types::ShardId::BEACON, blk.header.height),
                                blk.header.outgoing_receipts_root,
                            );
                        }
                        for anchor in &blk.shard_anchors {
                            if !anchor.outgoing_receipts_root.is_zero() {
                                restored_anchored_roots.insert(
                                    (anchor.shard_id, anchor.height),
                                    anchor.outgoing_receipts_root,
                                );
                            }
                        }
                    } else if let Ok(hdr) = db.get_block_header_by_height(bh) {
                        // Preservar ancla de Shard 0 aun si el cuerpo del bloque fue podado
                        if !hdr.outgoing_receipts_root.is_zero() {
                            restored_anchored_roots.insert(
                                (rots_consensus_types::ShardId::BEACON, hdr.height),
                                hdr.outgoing_receipts_root,
                            );
                        }
                    }
                }
                if !restored_anchored_roots.is_empty() {
                    let _ = db.save_anchored_receipts_roots(&restored_anchored_roots);
                }
            }
        }
        let highest = db
            .load_metadata()
            .map_err(|e| format!("Error fatal al cargar metadata de la cadena: {}", e))?
            .map(|m| m.highest_height)
            .unwrap_or(BlockHeight::new(0));
        let (utxo_set, _) = if boot_active_shards > 1 {
            db.load_utxo_state_with_wal_for_shard_checked(
                BlockHeight::new(TOTAL_BLOCKS_CANONICAL),
                highest,
                boot_active_shards,
                &mut restored_anchored_roots,
            )
            .map_err(|e| {
                format!(
                    "Error crítico al cargar estado UTXO multi-shard (snapshot + WAL): {}",
                    e
                )
            })?
        } else {
            db.load_utxo_state_with_wal_checked(BlockHeight::new(TOTAL_BLOCKS_CANONICAL), highest)
                .map_err(|e| format!("Error crítico al cargar estado UTXO (snapshot + WAL): {}", e))?
        };
        let mempool = Mempool::new(MempoolConfig::default());
        let mut bft_engine = BftEngine::new_with_storage(active_committee.clone(), keypair.clone(), db.base_dir())
            .map_err(|e| format!("Error al cargar reglas de seguridad de consenso: {}", e))?;
        if let Some(reward_addr) = config.reward_address {
            bft_engine.set_reward_address(reward_addr);
            println!("  ★ Pago Recompensas:  {}", reward_addr);
        } else {
            println!("  • Pago Recompensas:  ID Validador ({})", my_id);
        }

        // 3b. Configuración persistente de Criptografía por Umbral ML-KEM-1024 + Shamir (sin regeneración efímera)
        Self::init_or_load_threshold_keys_persistent(&mut bft_engine, &active_committee, my_id, db.base_dir())?;

        let accounts = db
            .load_account_snapshot()
            .map_err(|e| format!("Error fatal al cargar account.snapshot: {}", e))?;
        if let Some((entropy_h, _, _)) = db
            .load_epoch_entropy_snapshot()
            .map_err(|e| format!("Error fatal al cargar snapshot de entropía de época REE1: {}", e))?
        {
            if entropy_h > highest {
                return Err(format!(
                    "Error fatal fail-closed: snapshot de entropía de época REE1 (altura #{}) adelanta a highest_height (#{})",
                    entropy_h, highest
                ));
            }
        }
        let account_state = if !accounts.is_empty() {
            let mut state = rots_utxo::AccountLedgerState::with_accounts(accounts, highest);
            state.consolidate_from_utxo_set(&utxo_set, highest);
            state
        } else {
            let mut state = rots_utxo::AccountLedgerState::new();
            state.consolidate_from_utxo_set(&utxo_set, highest);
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
            i2p_only: config.i2p_only,
            i2p_enabled: effective_i2p_enabled,
            i2p_sam_addr: config.i2p_sam_addr.clone(),
            i2p_session_id: Some(format!("rots_p2p_{}", config.node_id)),
            i2p_key_path: Some(config.data_dir.join("i2p_destination.key")),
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

        // 5b. Provisión autónoma de Servicio Oculto Tor v3 vía puerto de control (omitido en modo estricto i2p_only)
        let onion_key_path = config.data_dir.join("onion_service.key");
        let p2p_target = effective_listen_addr;
        let virtual_p2p_port = effective_listen_addr.port();
        let mut onion_provisioned = config.i2p_only;

        if !config.i2p_only {
            // AUD7-B10: Envolver clave privada `.onion` y buffers intermedios en `Zeroizing`.
            let saved_onion_key = if onion_key_path.exists() {
                std::fs::read(&onion_key_path)
                    .ok()
                    .map(zeroize::Zeroizing::new)
                    .and_then(|raw| {
                        ClusterKeyManager::open_secret_bytes(&raw)
                            .ok()
                            .map(zeroize::Zeroizing::new)
                    })
                    .and_then(|plain| {
                        String::from_utf8(plain.to_vec())
                            .ok()
                            .map(zeroize::Zeroizing::new)
                    })
            } else {
                None
            };

            match rots_network::TorControlClient::setup_hidden_service_auto_with_password(
                saved_onion_key.as_ref().map(|s| s.trim()),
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
        }

        // 6. Conectar a los peers configurados y descubiertos (soporta IP directa, DNS y servicios Tor .onion)
        for peer in &initial_peers {
            if rots_network::PeerConnector::is_valid_pex_endpoint(peer) {
                let _ = net_handle.register_known_endpoint(peer.clone()).await;
            }
            let _ = net_handle.connect_endpoint(peer.clone()).await;
        }

        let is_running = Arc::new(AtomicBool::new(true));

        // 6a. Supervisor de reconexión periódica para peers iniciales (cubre arranques escalonados y reinicios)
        if !initial_peers.is_empty() {
            let recon_peers = initial_peers.clone();
            let recon_net = net_handle.clone();
            let recon_running = Arc::clone(&is_running);
            let recon_secs = if config.tor_only || config.i2p_only { 60 } else { 5 };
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
            let sup_net_handle = net_handle.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
                interval.tick().await;
                while sup_running.load(Ordering::Relaxed) {
                    interval.tick().await;
                    if !sup_running.load(Ordering::Relaxed) {
                        break;
                    }
                    // AUD7-B10: Envolver clave privada `.onion` y buffers intermedios en `Zeroizing`.
                    let saved_key = if sup_key_path.exists() {
                        std::fs::read(&sup_key_path)
                            .ok()
                            .map(zeroize::Zeroizing::new)
                            .and_then(|raw| {
                                ClusterKeyManager::open_secret_bytes(&raw)
                                    .ok()
                                    .map(zeroize::Zeroizing::new)
                            })
                            .and_then(|plain| {
                                String::from_utf8(plain.to_vec())
                                    .ok()
                                    .map(zeroize::Zeroizing::new)
                            })
                    } else {
                        None
                    };
                    if let Ok(onion_info) = rots_network::TorControlClient::setup_hidden_service_auto_with_password(
                        saved_key.as_ref().map(|s| s.trim()),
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
                        let onion_ep = format!("{}:{}", onion_info.onion_address, onion_info.virtual_port);
                        let _ = sup_net_handle.register_known_endpoint(onion_ep.clone()).await;
                        if let Some(ref disc_url) = sup_disc_url {
                            let reg_url = disc_url.clone();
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

        // 7. Instanciar `ShardManager` (y restaurar `ShardControlState` persistido si existía un split previo, CRIT-02)
        let view_timeout_ticks = config
            .view_timeout_ticks
            .unwrap_or(if config.tor_only || config.i2p_only { 6 } else { 3 });
        let shard_manager = Arc::new(Mutex::new(super::shard_manager::ShardManager::new(
            Arc::clone(&worker),
            Arc::clone(&utxo_arc),
            Arc::clone(&mempool_arc),
            rots_consensus_types::MIN_VALIDATORS_PER_SHARD_MAINNET,
            total_emission_blocks,
        )));
        if let Some(persisted_shard_state) = persisted_shard_state_boot {
            if persisted_shard_state.active_shards > 1 {
                {
                    let mut sm = shard_manager.lock().unwrap_or_else(|e| e.into_inner());
                    for ((src_sid, src_h), root) in &restored_anchored_roots {
                        sm.record_anchored_receipts_root(*src_sid, *src_h, *root);
                    }
                }
                let persisted_committees = db_arc
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .load_shard_committees()
                    .map_err(|e| {
                        format!(
                            "Error crítico cargando subcomités multi-shard persistidos SHCM1 (fail-closed): {e}"
                        )
                    })?;
                let cands = staking_pool
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .all_candidates();
                // C-03 / AUD18-C02: Usar `last_epoch_seed` persistido en SHCS2; si existe SHCM1,
                // se permite fallback inerte a `genesis_hash` porque SHCM1 gobierna la restauración.
                let restore_seed = if !persisted_shard_state.last_epoch_seed.is_zero() {
                    persisted_shard_state.last_epoch_seed
                } else if persisted_committees.is_some() {
                    genesis_hash
                } else {
                    return Err(
                        "Error crítico C-03: ShardControlState persistido (active_shards > 1) carece de last_epoch_seed y no existe SHCM1; se aborta arranque fail-closed para evitar divergencia de subcomités"
                            .into(),
                    );
                };
                let restore_h = {
                    let mut w = worker.lock().unwrap_or_else(|e| e.into_inner());
                    let h = w.last_committed_height;
                    w.epoch_seeds_by_height.insert(h, restore_seed);
                    h
                };
                let data_dir_restore = config.data_dir.clone();
                let kp_restore = keypair.clone();
                shard_manager
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .restore_from_persisted_state_with_committees(
                        persisted_shard_state,
                        persisted_committees,
                        &cands,
                        &restore_seed,
                        restore_h,
                        |sid, _vs| {
                            let sdb = Database::open_for_shard(&data_dir_restore, sid.as_u16())
                                .map_err(|e| e.to_string())?;
                            Ok((kp_restore.clone(), Arc::new(Mutex::new(sdb))))
                        },
                        Some((&net_handle, config.block_time_secs, view_timeout_ticks)),
                    )
                    .map_err(|e| {
                        format!("Error crítico restaurando ShardControlState persistido (fail-closed): {e}")
                    })?;
            }
        }
        let initial_active_shards = shard_manager
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_shards();
        let active_shards_atomic = Arc::new(std::sync::atomic::AtomicU16::new(initial_active_shards));
        let rpc_shard_states: rots_rpc::ShardStateMap = Arc::new(std::sync::RwLock::new(
            shard_manager
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .snapshot_rpc_shard_states(),
        ));
        let initial_topics: Vec<u8> = (0..initial_active_shards.min(64) as u8).collect();
        let _ = net_handle.subscribe_topics(initial_topics).await;

        // Tarea en segundo plano para refrescar periódicamente nuevos peers y mempool desde Cloudflare (omitida en i2p_only para evitar fuga de IP)
        if !config.i2p_only {
        if let Some(discovery_url) = config.discovery_url.clone() {
            let disc_handle = net_handle.clone();
            let disc_running = Arc::clone(&is_running);
            let disc_interval = config.discovery_interval_secs.max(15);
            let known_peers = Arc::new(Mutex::new(initial_peers.clone()));
            let shard_mgr_disc = Arc::clone(&shard_manager);
            let staking_disc = Arc::clone(&staking_pool);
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
                        const MAX_DISCOVERY_KNOWN_PEERS: usize = 512;
                        const MAX_DISCOVERY_DIALS_PER_CYCLE: usize = 32;
                        let to_connect: Vec<String> = {
                            let mut known = known_peers.lock().unwrap_or_else(|e| e.into_inner());
                            let mut list = Vec::new();
                            for p in new_peers.into_iter().take(64) {
                                // AUD-M04: Filtro anti-SSRF también en modo no-tor_only y acotamiento de known_peers
                                if tor_only_disc {
                                    if !is_valid_onion_v3_endpoint(&p) {
                                        continue;
                                    }
                                } else if !rots_network::PeerConnector::is_valid_pex_endpoint(&p) {
                                    continue;
                                }
                                if !known.contains(&p) {
                                    println!("[Rots Discovery] Nuevo validador/peer detectado en Cloudflare: {}. Conectando...", p);
                                    if known.len() >= MAX_DISCOVERY_KNOWN_PEERS {
                                        known.remove(0);
                                    }
                                    known.push(p.clone());
                                }
                                if list.len() < MAX_DISCOVERY_DIALS_PER_CYCLE && !list.contains(&p) {
                                    list.push(p);
                                }
                            }
                            list
                        };

                        for p in to_connect {
                            let _ = disc_handle.connect_public_endpoint(p).await;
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
                                // A-16: Acotar longitud hex antes de decodificar (máx 4 MiB hex = 2 MiB binario)
                                if raw_hex.len() > 4_194_304 {
                                    continue;
                                }
                                if let Ok(tx_bytes) = super::hex::hex_decode(&raw_hex) {
                                    if let Ok((tx, consumed)) = rots_storage::StorageCodec::decode_transaction(&tx_bytes) {
                                        if consumed != tx_bytes.len() {
                                            continue;
                                        }
                                        // A-16 / MED-11: Validar reglas completas de depósito de staking contra StakingPool
                                        let reserve_addr = rots_staking::staking_reserve_address();
                                        let mut staking_valid = true;
                                        for out in &tx.outputs {
                                            if out.recipient_pubkey_hash == reserve_addr {
                                                if out.is_confidential() || out.amount.is_zero() {
                                                    staking_valid = false;
                                                    break;
                                                }
                                                let first_pk = tx.inputs.first().map(|i| i.public_key.as_slice());
                                                let Some(pk) = first_pk.filter(|p| !p.is_empty()) else {
                                                    staking_valid = false;
                                                    break;
                                                };
                                                let pool = staking_disc.lock().unwrap_or_else(|e| e.into_inner());
                                                if pool.validate_stake_deposit(pk, out.amount).is_err() {
                                                    staking_valid = false;
                                                    break;
                                                }
                                            }
                                        }
                                        if !staking_valid {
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

                                        // CRIT-02: Enrutar TX de Cloudflare al shard propietario vía ShardManager
                                        let tx_clone = tx.clone();
                                        let submit_res = shard_mgr_disc
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .submit_transaction(tx, height, now);
                                        if let Ok((target_shard, _)) = submit_res {
                                            println!("[Gateway Sync] Transacción importada desde Cloudflare (shard={}): {}", target_shard, tx_clone.tx_id());
                                            let disc_net = disc_handle.clone();
                                            let topic = target_shard.as_u16().min(63) as u8;
                                            tokio::spawn(async move {
                                                if topic == 0 {
                                                    let _ = disc_net.broadcast_tx(tx_clone).await;
                                                } else {
                                                    let _ = disc_net.broadcast_tx_for_topic(topic, tx_clone).await;
                                                }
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
        }

        // 7b. Si se configuró servidor RPC, iniciarlo en segundo plano (confinar a loopback en tor_only/i2p_only)
        if let Some(mut rpc_addr) = config.rpc_addr {
            if (config.tor_only || config.i2p_only) && !rpc_addr.ip().is_loopback() {
                rpc_addr = std::net::SocketAddr::from(([127, 0, 0, 1], rpc_addr.port()));
                println!("  • [Privacidad] RPC confinado automáticamente a {}", rpc_addr);
            }
            let net_broadcaster = net_handle.clone();
            let active_shards_for_rpc = Arc::clone(&active_shards_atomic);
            let shard_mgr_for_rpc = Arc::clone(&shard_manager);
            let worker_for_rpc_wake = Arc::clone(&worker);
            let tx_broadcaster: rots_rpc::TxBroadcaster = Arc::new(move |tx| {
                let net = net_broadcaster.clone();
                let s = active_shards_for_rpc.load(Ordering::Relaxed).max(1);
                let topic = if s > 1
                    && !tx.is_confidential()
                    && !tx.inputs.iter().any(|i| i.is_confidential())
                {
                    tx.inputs
                        .first()
                        .filter(|i| !i.public_key.is_empty())
                        .map(|i| {
                            let addr = rots_crypto_hash::hash512(&i.public_key);
                            rots_utxo::shard_of_address(&addr, s).as_u16() as u8
                        })
                        .unwrap_or(0u8)
                } else {
                    0u8
                };
                // AUD5-M04: Despertar el shard secundario local si estaba `Idle` al aceptar una TX vía RPC.
                if topic > 0 {
                    let h = worker_for_rpc_wake
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .last_committed_height;
                    let sid = rots_consensus_types::ShardId::new(topic as u16);
                    let mut sm = shard_mgr_for_rpc
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    sm.wake_shard_if_idle(sid, h);
                    if let Some(rt) = sm.shards.get(&sid) {
                        rt.view_notify.notify_one();
                    }
                }
                tokio::spawn(async move {
                    let res = if topic == 0 {
                        net.broadcast_tx(tx).await
                    } else {
                        net.broadcast_tx_for_topic(topic, tx).await
                    };
                    if let Err(e) = res {
                        eprintln!("[GossipTx Broadcast] Error al difundir transacción (topic={topic}): {e}");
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
                active_shards: Arc::clone(&active_shards_atomic),
                shard_states: Arc::clone(&rpc_shard_states),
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
        let mut net_state = NetworkEventState::new(
            Some(peers_db_path),
            config.tor_only,
            config.i2p_only,
            &initial_peers,
        );
        let mut last_sharded_height = {
            let w = worker.lock().unwrap_or_else(|e| e.into_inner());
            w.last_committed_height
        };
        let mut sync_retry_interval = tokio::time::interval(std::time::Duration::from_secs(8));
        sync_retry_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        sync_retry_interval.tick().await;
        // AUD7-B08: Capturar también SIGTERM en Unix (systemd/Docker/Kubernetes) para apagado ordenado.
        #[cfg(unix)]
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Error registrando manejador SIGTERM");

        while is_running.load(Ordering::Relaxed) {
            #[cfg(unix)]
            tokio::select! {
                Some(event) = event_rx.recv() => {
                    NetworkEventHandler::handle_event_with_shards(
                        event,
                        &worker,
                        Some(&shard_manager),
                        &net_handle,
                        &mut net_state,
                    ).await;
                }
                _ = sync_retry_interval.tick() => {
                    NetworkEventHandler::poll_pending_sync(&worker, &net_handle, &mut net_state).await;
                }
                _ = tokio::signal::ctrl_c() => {
                    println!("\n[Rots] Señal de interrupción recibida (Ctrl+C). Apagando nodo validador ordenadamente...");
                    is_running.store(false, Ordering::Relaxed);
                    break;
                }
                _ = sigterm.recv() => {
                    println!("\n[Rots] Señal SIGTERM recibida. Apagando nodo validador ordenadamente...");
                    is_running.store(false, Ordering::Relaxed);
                    break;
                }
            }
            #[cfg(not(unix))]
            tokio::select! {
                Some(event) = event_rx.recv() => {
                    NetworkEventHandler::handle_event_with_shards(
                        event,
                        &worker,
                        Some(&shard_manager),
                        &net_handle,
                        &mut net_state,
                    ).await;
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

            // C-09 / AUD7-A04 / AUD18-A02: Cableado real de `ShardManager` tras cada bloque finalizado de Shard 0 (Beacon),
            // adelantando en O(1) tras State Sync o poda para evitar barridos síncronos O(H) de alturas inexistentes.
            let (current_committed, state_sync_height, worker_active_shards) = {
                let w = worker.lock().unwrap_or_else(|e| e.into_inner());
                (w.last_committed_height, w.last_state_sync_height, w.active_shards)
            };
            let sm_active_shards = shard_manager
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .active_shards();
            // AUD18-A02: Instanciar o reconciliar shards secundarios en caliente tras un State Sync RSN3
            // que eleve `active_shards` o haga avanzar `state_sync_height`.
            let state_sync_advanced =
                state_sync_height.is_some_and(|sync_h| sync_h > last_sharded_height);
            if worker_active_shards > 1
                && (worker_active_shards > sm_active_shards || state_sync_advanced)
            {
                let anchored_roots_snap = {
                    let w = worker.lock().unwrap_or_else(|e| e.into_inner());
                    w.anchored_receipts_roots.clone()
                };
                let persisted_opt = {
                    let db = db_arc.lock().unwrap_or_else(|e| e.into_inner());
                    (
                        db.load_shard_control_state().ok().flatten(),
                        db.load_shard_committees().ok().flatten(),
                    )
                };
                if let (Some(shcs), shcm_opt) = persisted_opt {
                    let cands = staking_pool
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .all_candidates();
                    let restore_seed = if !shcs.last_epoch_seed.is_zero() {
                        shcs.last_epoch_seed
                    } else {
                        genesis_hash
                    };
                    let data_dir_restore = config.data_dir.clone();
                    let kp_restore = keypair.clone();
                    let restore_res = {
                        let mut mgr = shard_manager.lock().unwrap_or_else(|e| e.into_inner());
                        for ((sid, h), root) in &anchored_roots_snap {
                            mgr.record_anchored_receipts_root(*sid, *h, *root);
                        }
                        mgr.restore_from_persisted_state_with_committees(
                            shcs,
                            shcm_opt,
                            &cands,
                            &restore_seed,
                            current_committed,
                            |sid, _vs| {
                                let sdb = Database::open_for_shard(&data_dir_restore, sid.as_u16())
                                    .map_err(|e| e.to_string())?;
                                Ok((kp_restore.clone(), Arc::new(Mutex::new(sdb))))
                            },
                            Some((&net_handle, config.block_time_secs, view_timeout_ticks)),
                        )
                        .map(|()| (mgr.active_shards(), mgr.snapshot_rpc_shard_states()))
                    };
                    match restore_res {
                        Ok((new_active, rpc_states_snap)) => {
                            active_shards_atomic.store(new_active, Ordering::Relaxed);
                            if let Ok(mut map) = rpc_shard_states.write() {
                                *map = rpc_states_snap;
                            }
                            let topics: Vec<u8> = (0..new_active.min(64) as u8).collect();
                            let _ = net_handle.subscribe_topics(topics).await;
                            let peers = net_state.connected_peer_addrs();
                            if !peers.is_empty() {
                                for sid_u16 in sm_active_shards.max(1)..new_active.min(64) {
                                    let topic = sid_u16 as u8;
                                    for peer in &peers {
                                        let _ = net_handle
                                            .send_direct_for_topic(
                                                *peer,
                                                topic,
                                                rots_network::NetworkMessage::GetStateSnapshot,
                                            )
                                            .await;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!(
                                "[ShardManager] Error restaurando shards en caliente tras State Sync RSN3: {e}"
                            );
                        }
                    }
                }
            }
            if let Some(sync_h) = state_sync_height {
                if sync_h > last_sharded_height {
                    last_sharded_height = sync_h;
                }
            }
            if current_committed > last_sharded_height {
                let pruned_floor = {
                    let db = db_arc.lock().unwrap_or_else(|e| e.into_inner());
                    db.get_last_pruned_height()
                        .ok()
                        .flatten()
                        .unwrap_or(BlockHeight::GENESIS)
                };
                if pruned_floor > last_sharded_height {
                    last_sharded_height = pruned_floor.min(current_committed);
                }
            }
            if current_committed > last_sharded_height {
                let next_h = BlockHeight::new(last_sharded_height.as_u64().saturating_add(1));
                let mut h_cursor = next_h.as_u64();
                let target_h = current_committed.as_u64();
                while h_cursor <= target_h {
                    let bh = BlockHeight::new(h_cursor);
                    let blk_opt = {
                        let db = db_arc.lock().unwrap_or_else(|e| e.into_inner());
                        db.get_block_by_height(bh).ok()
                    };
                    if let Some(blk) = blk_opt {
                        let tx_weight = blk.total_tx_weight_bytes();
                        let batch_bytes = blk
                            .batch_sig_proof
                            .as_ref()
                            .map(|p| p.to_bytes().len())
                            .unwrap_or(0);
                        let stark_txs = blk
                            .regular_transactions()
                            .iter()
                            .filter(|t| {
                                t.is_confidential()
                                    || t.inputs.iter().any(|i| i.public_key.len() == 49)
                            })
                            .count() as u64;
                        // AUD6-A01: Liberar `staking_pool` antes de bloquear `worker` o `db_arc`
                        // para eliminar deadlock AB-BA con PacemakerLoop (`worker -> db -> staking_pool`).
                        let (candidates, is_epoch_boundary, _bpe, epoch_num) = {
                            let pool = staking_pool.lock().unwrap_or_else(|e| e.into_inner());
                            (
                                pool.all_candidates(),
                                pool.schedule().is_epoch_boundary(bh),
                                pool.schedule().effective_blocks_per_epoch(),
                                pool.schedule().epoch_at_height(bh),
                            )
                        };
                        let epoch_seed = if is_epoch_boundary {
                            // CRIT-02: Reutilizar la semilla exacta computada por ConsensusWorker o
                            // derivarla con paridad 1:1 (get_block_header_by_height + signatures_commitment).
                            let cached = worker
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .epoch_seeds_by_height
                                .get(&bh)
                                .copied();
                            if let Some(exact_seed) = cached {
                                exact_seed
                            } else {
                                // AUD16-A01: Delegar en `collect_epoch_entropy` para usar
                                // `effective_blocks_per_epoch()` y el cálculo exacto sin off-by-one.
                                // `staking_pool` ya fue liberado antes de bloquear `worker` (AUD6-A01).
                                let prev_h = h_cursor.saturating_sub(1);
                                let (epoch_hashes, mut epoch_qc_entropy) = worker
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .collect_epoch_entropy(BlockHeight::new(prev_h));
                                if !blk.header.justify_qc.is_genesis() {
                                    epoch_qc_entropy.push(blk.header.justify_qc.signatures_commitment());
                                }
                                rots_staking::RandomBeacon::compute_epoch_seed_checked(
                                    epoch_num,
                                    &epoch_hashes,
                                    &epoch_qc_entropy,
                                )
                                .unwrap_or_else(|_| rots_crypto_hash::hash512(blk.block_hash().as_bytes()))
                            }
                        } else {
                            rots_crypto_hash::hash512(blk.block_hash().as_bytes())
                        };
                        let data_dir_clone = config.data_dir.clone();
                        let kp_clone = keypair.clone();
                        let prev_shards_before = shard_manager
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .active_shards();
                        let split_res = {
                            let mut mgr = shard_manager.lock().unwrap_or_else(|e| e.into_inner());
                            mgr.on_beacon_block_finalized(
                                bh,
                                tx_weight,
                                batch_bytes,
                                stark_txs,
                                &candidates,
                                &epoch_seed,
                                is_epoch_boundary,
                                |sid, _vs| {
                                    let sdb = Database::open_for_shard(&data_dir_clone, sid.as_u16())
                                        .map_err(|e| e.to_string())?;
                                    Ok((kp_clone.clone(), Arc::new(Mutex::new(sdb))))
                                },
                                Some((&net_handle, config.block_time_secs, view_timeout_ticks)),
                            )
                        };
                        match split_res {
                            Ok(true) => {
                                if is_epoch_boundary {
                                    worker
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .epoch_seeds_by_height
                                        .retain(|h, _| *h > bh);
                                }
                                let (
                                    new_shards,
                                    shard_committees_snap,
                                    pending_anchors_snap,
                                    anchored_roots_snap,
                                    control_state_snap,
                                    rpc_states_snap,
                                ) = {
                                    let mut mgr = shard_manager.lock().unwrap_or_else(|e| e.into_inner());
                                    let mut comms = std::collections::BTreeMap::new();
                                    for sid_u16 in 0..mgr.active_shards() {
                                        let sid = rots_consensus_types::ShardId::new(sid_u16);
                                        if let Some(sw) = mgr.shards.get(&sid) {
                                            let sw_guard = sw.worker.lock().unwrap_or_else(|e| e.into_inner());
                                            comms.insert(sid, sw_guard.engine.validator_set.clone());
                                        }
                                    }
                                    let anchors = std::mem::take(&mut mgr.pending_anchors_for_beacon);
                                    let roots = mgr.anchored_receipts_roots.clone();
                                    (
                                        mgr.active_shards(),
                                        comms,
                                        anchors,
                                        roots,
                                        mgr.control_state.clone(),
                                        mgr.snapshot_rpc_shard_states(),
                                    )
                                };
                                // CRIT-02 / AUD-A01 / AUD6-A03 / AUD17-C01: Persistir atómicamente ShardControlState (SHCS2)
                                // y los subcomités vigentes (SHCM1) en cada split, rotación de época o slashing.
                                // Los errores se propagan explícitamente (fail-closed) para evitar divergencia SHCS2/SHCM1 vs UTXO.
                                let persist_res: Result<(), String> = {
                                    let db = db_arc.lock().unwrap_or_else(|e| e.into_inner());
                                    db.save_shard_control_state(&control_state_snap)
                                        .map_err(|e| format!("[ShardManager] Error crítico persistiendo SHCS2: {e}"))
                                        .and_then(|()| {
                                            if new_shards > 1 {
                                                db.save_shard_committees(&shard_committees_snap).map_err(|e| {
                                                    format!("[ShardManager] Error crítico persistiendo SHCM1: {e}")
                                                })
                                            } else {
                                                Ok(())
                                            }
                                        })
                                };
                                if let Err(e) = persist_res {
                                    eprintln!("{e}");
                                    return Err(e);
                                }
                                if new_shards > prev_shards_before {
                                    {
                                        let mut w = worker.lock().unwrap_or_else(|e| e.into_inner());
                                        w.active_shards = new_shards;
                                        w.shard_committees = shard_committees_snap;
                                        w.pending_shard_anchors.extend(pending_anchors_snap);
                                        w.anchored_receipts_roots.extend(anchored_roots_snap);
                                    }
                                    if let Ok(mut map) = rpc_shard_states.write() {
                                        *map = rpc_states_snap;
                                    }
                                    active_shards_atomic.store(new_shards, Ordering::Relaxed);
                                    let topics: Vec<u8> = (0..new_shards.min(64) as u8).collect();
                                    let _ = net_handle.subscribe_topics(topics).await;
                                } else if new_shards > 1 {
                                    let mut w = worker.lock().unwrap_or_else(|e| e.into_inner());
                                    w.shard_committees = shard_committees_snap;
                                }
                                last_sharded_height = bh;
                            }
                            Ok(false) => {
                                if is_epoch_boundary {
                                    worker
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .epoch_seeds_by_height
                                        .retain(|h, _| *h > bh);
                                }
                                last_sharded_height = bh;
                            }
                            Err(e) => {
                                eprintln!(
                                    "[ShardManager] Error procesando bloque beacon #{}: {}",
                                    h_cursor, e
                                );
                                break;
                            }
                        }
                    } else {
                        last_sharded_height = bh;
                    }
                    h_cursor = h_cursor.saturating_add(1);
                }
            }

            // CRIT-02 / CRIT-03: Orquestar en vivo anclajes, recibos cross-shard, raíces ancladas y equivocaciones
            shard_manager
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sync_live_shards(current_committed);
        }

        println!("[Rots] Nodo validador finalizado. Todos los bloques y estados están sincronizados en disco.");
        Ok(())
    }

    /// Carga `StakingPool` desde disco fallando en modo fail-closed ante corrupción o error de E/S (AUD8-A02).
    fn load_or_init_staking_pool(
        db: &Database,
        val_set: &rots_consensus_types::ValidatorSet,
    ) -> Result<StakingPool, String> {
        match db.load_staking_pool() {
            Ok(Some(persisted)) => {
                println!(
                    "  • Staking Pool:    Restaurado desde disco (Época {}, {} candidatos)",
                    persisted.current_epoch(),
                    persisted.all_candidates().len()
                );
                Ok(persisted)
            }
            Ok(None) => {
                let fresh = StakingPool::new(val_set.clone(), EpochSchedule::default());
                db.save_staking_pool(&fresh)
                    .map_err(|e| format!("Error persistiendo StakingPool inicial: {}", e))?;
                Ok(fresh)
            }
            Err(e) => Err(format!(
                "Seguridad Staking (AUD8-A02): error crítico leyendo staking.snapshot persistido ({}); arranque abortado fail-closed para impedir reseteo a Génesis",
                e
            )),
        }
    }

    /// Verifica si un puerto TCP local está escuchando.
    fn is_local_port_open(port: u16) -> bool {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(250)).is_ok()
    }

    /// Detecta si `i2pd` con puente SAMv3 está activo; si no, intenta localizar y lanzar `i2pd`
    /// automáticamente en segundo plano con SAMv3 habilitado en loopback.
    async fn ensure_i2pd_running(data_dir: &std::path::Path, custom_sam_addr: Option<&str>) {
        let sam_str = custom_sam_addr.unwrap_or(rots_network::DEFAULT_I2P_SAM_ADDR);
        let sam_sock: std::net::SocketAddr = sam_str
            .parse()
            .unwrap_or_else(|_| std::net::SocketAddr::from(([127, 0, 0, 1], 7656)));

        if std::net::TcpStream::connect_timeout(&sam_sock, std::time::Duration::from_millis(300)).is_ok() {
            println!("  • Cliente I2Pd:      Activo y listo en SAMv3 ({})", sam_sock);
            return;
        }

        // Si el usuario configuró un SAMv3 remoto (no loopback), no lanzar daemon local.
        if !sam_sock.ip().is_loopback() {
            println!("  • Cliente I2Pd:      Esperando puente SAMv3 externo en {}...", sam_sock);
            return;
        }

        println!("  • Cliente I2Pd:      SAMv3 no detectado en {}. Buscando instalación local de i2pd...", sam_sock);

        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("i2pd").join("i2pd.exe"));
                candidates.push(dir.join("i2pd.exe"));
                candidates.push(dir.join("i2pd").join("i2pd"));
                candidates.push(dir.join("i2pd"));
            }
        }
        candidates.push(std::path::PathBuf::from("./i2pd/i2pd.exe"));
        candidates.push(std::path::PathBuf::from("./i2pd.exe"));
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            candidates.push(std::path::PathBuf::from(&local_app).join("i2pd").join("i2pd.exe"));
        }
        candidates.push(std::path::PathBuf::from(r"C:\Program Files\i2pd\i2pd.exe"));
        candidates.push(std::path::PathBuf::from(r"C:\Program Files (x86)\i2pd\i2pd.exe"));

        let i2p_data_dir = data_dir.join("i2pd_data");
        let _ = std::fs::create_dir_all(&i2p_data_dir);
        let sam_ip = sam_sock.ip().to_string();
        let sam_port = sam_sock.port().to_string();
        let mut launched = false;

        for cand in candidates {
            if cand.is_file() {
                println!("  • Cliente I2Pd:      Iniciando daemon i2pd desde {}...", cand.display());
                let res = std::process::Command::new(&cand)
                    .env_remove("ROTS_KEY_PASSPHRASE")
                    .arg("--sam.enabled=true")
                    .arg(format!("--sam.address={sam_ip}"))
                    .arg(format!("--sam.port={sam_port}"))
                    .arg(format!("--datadir={}", i2p_data_dir.display()))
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

        if !launched {
            let res = std::process::Command::new("i2pd")
                .env_remove("ROTS_KEY_PASSPHRASE")
                .arg("--sam.enabled=true")
                .arg(format!("--sam.address={sam_ip}"))
                .arg(format!("--sam.port={sam_port}"))
                .arg(format!("--datadir={}", i2p_data_dir.display()))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
            if res.is_ok() {
                println!("  • Cliente I2Pd:      Iniciando daemon `i2pd` del sistema...");
                launched = true;
            }
        }

        if launched {
            for _ in 0..30 {
                if std::net::TcpStream::connect_timeout(&sam_sock, std::time::Duration::from_millis(250)).is_ok() {
                    println!("  ★ Cliente I2Pd:      Puente SAMv3 listo en {}", sam_sock);
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            println!("  • Cliente I2Pd:      Iniciado en segundo plano; el supervisor conectará en cuanto abra SAMv3.");
        } else {
            println!("  ⚠️ Cliente I2Pd:     No se encontró `i2pd` instalado ni activo en {}.", sam_sock);
            println!("                       Instala i2pd (https://i2pd.website/) o colócalo en ./i2pd/i2pd.exe");
            println!("                       y habilita `sam.enabled = true` (puerto {}).", sam_sock.port());
            println!("                       El supervisor reintentará automáticamente cada 30s.");
        }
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
                    .env_remove("ROTS_KEY_PASSPHRASE")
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
                .env_remove("ROTS_KEY_PASSPHRASE")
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
                        .env_remove("ROTS_KEY_PASSPHRASE")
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
            // C-11: Verificar integridad criptográfica del `committee.txt` descargado salvo opt-in explícito
            let allow_unverified = std::env::var("ROTS_ALLOW_UNVERIFIED_CLOUDFLARE_BOOTSTRAP")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let downloaded_hash = rots_crypto_hash::hash512(raw_txt.as_bytes()).to_hex();
            let expected_hash_opt = std::env::var("ROTS_EXPECTED_COMMITTEE_HASH")
                .ok()
                .filter(|s| !s.trim().is_empty());
            if let Some(expected_hash) = expected_hash_opt {
                if !expected_hash.trim().eq_ignore_ascii_case(&downloaded_hash) {
                    return Err(format!(
                        "Seguridad BFT (C-11): hash de committee.txt descargado ({downloaded_hash}) no coincide con ROTS_EXPECTED_COMMITTEE_HASH"
                    ));
                }
            } else if !allow_unverified {
                return Err(
                    "Seguridad BFT (C-11): descarga remota de committee.txt sin hash fijado bloqueada. Defina ROTS_EXPECTED_COMMITTEE_HASH=<blake3-512> o ROTS_ALLOW_UNVERIFIED_CLOUDFLARE_BOOTSTRAP=1".into(),
                );
            }
            // B-07: Parsear directamente desde memoria sin re-leer tmp_path tras verificar ROTS_EXPECTED_COMMITTEE_HASH
            if let Ok(val_set) = CommitteeManager::parse_committee_str(&raw_txt) {
                let tmp_path = committee_path.with_extension("txt.download");
                if let Some(parent) = tmp_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if std::fs::write(&tmp_path, raw_txt.as_bytes()).is_ok() {
                    let _ = std::fs::rename(&tmp_path, committee_path)
                        .or_else(|_| std::fs::copy(&tmp_path, committee_path).map(|_| ()));
                    let _ = std::fs::remove_file(&tmp_path);
                }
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
        }

        // R2-C07: Prohibir fallback silencioso a /api/peers si /committee.txt falla o no está disponible,
        // salvo opt-in explícito de desarrollo `ROTS_ALLOW_UNVERIFIED_CLOUDFLARE_BOOTSTRAP=1` (sin ROTS_EXPECTED_COMMITTEE_HASH).
        let allow_unverified = std::env::var("ROTS_ALLOW_UNVERIFIED_CLOUDFLARE_BOOTSTRAP")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if !allow_unverified || std::env::var("ROTS_EXPECTED_COMMITTEE_HASH").is_ok() {
            return Err(
                "Seguridad BFT (C-11): /committee.txt no disponible y fallback no verificado a /api/peers bloqueado"
                    .into(),
            );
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
                                .map(zeroize::Zeroizing::new)
                                .and_then(|raw| {
                                    ClusterKeyManager::open_secret_bytes(&raw)
                                        .ok()
                                        .map(zeroize::Zeroizing::new)
                                })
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
            let share_plain = share.to_zeroizing_bytes();
            if let Ok(sealed) = ClusterKeyManager::seal_secret_bytes(&share_plain) {
                let sealed = zeroize::Zeroizing::new(sealed);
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

    #[test]
    fn test_aud8_a02_corrupted_staking_snapshot_fails_closed_without_overwrite() {
        let kp = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();
        let pk = kp.public_key().as_bytes().to_vec();
        let id = hash512(&pk);
        let val_set = rots_consensus_types::ValidatorSet::new(vec![
            rots_consensus_types::ValidatorInfo {
                validator_id: id,
                public_key: pk,
                weight: 1,
            },
        ])
        .unwrap();

        let tmp_dir = std::env::temp_dir().join(format!(
            "rots_aud8_a02_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let db = Database::open(&tmp_dir).unwrap();

        // 1. Primer arranque (Ok(None)) inicializa y persiste el pool
        let initial = ServerDaemon::load_or_init_staking_pool(&db, &val_set)
            .expect("Primer arranque debe inicializar StakingPool");
        assert_eq!(initial.current_epoch().as_u64(), 0);

        // 2. Corromper staking.snapshot en disco
        let snap_path = tmp_dir.join("state").join("staking.snapshot");
        let corrupted_bytes = b"CORRUPTED_STAKING_SNAPSHOT_BYTES_AUD8_A02".to_vec();
        std::fs::write(&snap_path, &corrupted_bytes).unwrap();

        // 3. Re-cargar DEBE fallar fail-closed y NO sobrescribir el archivo en disco
        let err = ServerDaemon::load_or_init_staking_pool(&db, &val_set)
            .expect_err("Snapshot corrupto debe abortar fail-closed");
        assert!(err.contains("AUD8-A02"));
        assert_eq!(
            std::fs::read(&snap_path).unwrap(),
            corrupted_bytes,
            "El archivo corrupto no debe sobrescribirse silenciosamente con Génesis"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
