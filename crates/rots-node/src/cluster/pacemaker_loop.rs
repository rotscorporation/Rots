//! Bucle del Pacemaker que controla turnos de liderazgo, cadencia temporal y timeouts.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rots_network::NetworkHandle;
use tokio::sync::Notify;
use tokio::time::{sleep, Instant};

use super::consensus_worker::SharedConsensusWorker;

/// Bucle temporal del Pacemaker de HotStuff BFT.
pub struct PacemakerLoop;

impl PacemakerLoop {
    /// Inicia el bucle asíncrono que evalúa el liderazgo del nodo periódicamente.
    pub async fn run(
        worker: SharedConsensusWorker,
        network: NetworkHandle,
        block_time_secs: u64,
        max_rounds: Option<u64>,
        is_running: Arc<AtomicBool>,
    ) {
        Self::run_with_timeout(worker, network, block_time_secs, max_rounds, 3, is_running).await
    }

    /// Inicia el bucle del Pacemaker permitiendo calibrar el umbral `view_timeout_ticks` (ej. para latencia Tor).
    pub async fn run_with_timeout(
        worker: SharedConsensusWorker,
        network: NetworkHandle,
        block_time_secs: u64,
        max_rounds: Option<u64>,
        view_timeout_ticks: u64,
        is_running: Arc<AtomicBool>,
    ) {
        let notify = Arc::new(Notify::new());
        Self::run_reactive_with_timeout(
            worker,
            network,
            block_time_secs,
            max_rounds,
            view_timeout_ticks,
            is_running,
            notify,
        )
        .await;
    }

    /// Bucle reactivo del Pacemaker (inspirado en NEAR Doomslug / HotStuff reactivo):
    /// despierta inmediatamente vía `view_notify` cuando se forma un QC/TC sin esperar el `sleep` completo,
    /// respetando un intervalo mínimo entre bloques para no saturar Tor/I2P.
    pub async fn run_reactive_with_timeout(
        worker: SharedConsensusWorker,
        network: NetworkHandle,
        block_time_secs: u64,
        max_rounds: Option<u64>,
        view_timeout_ticks: u64,
        is_running: Arc<AtomicBool>,
        view_notify: Arc<Notify>,
    ) {
        Self::run_reactive_with_timeout_and_idle(
            worker,
            network,
            block_time_secs,
            max_rounds,
            view_timeout_ticks,
            is_running,
            Arc::new(AtomicBool::new(false)),
            view_notify,
        )
        .await;
    }

    /// Bucle reactivo del Pacemaker con soporte de estado `ShardActivity::Idle` (M-05):
    /// cuando `is_idle == true` en shards secundarios, pausa propuestas y timeouts hasta despertar vía `view_notify`.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_reactive_with_timeout_and_idle(
        worker: SharedConsensusWorker,
        network: NetworkHandle,
        block_time_secs: u64,
        max_rounds: Option<u64>,
        view_timeout_ticks: u64,
        is_running: Arc<AtomicBool>,
        is_idle: Arc<AtomicBool>,
        view_notify: Arc<Notify>,
    ) {
        let mut round_counter: u64 = 0;
        let interval = Duration::from_secs(block_time_secs.max(1));
        let min_block_interval = Duration::from_millis((block_time_secs.max(1) * 250).min(1000));
        let mut last_proposal_instant = Instant::now()
            .checked_sub(interval)
            .unwrap_or_else(Instant::now);

        // BFT-01 / CRIT-01: Rastrear progreso de vista y shard_id para aislar tópicos P2P
        let (mut last_seen_view, shard_id) = {
            let w = worker.lock().unwrap_or_else(|e| e.into_inner());
            (w.engine.pacemaker.current_view(), w.engine.shard_id)
        };
        let topic: u8 = shard_id.as_u16().min(63) as u8;
        let mut ticks_in_view: u64 = 0;
        let mut view_entered_at = Instant::now();
        let mut last_proposed_view: Option<rots_consensus_types::ViewNumber> = None;
        let timeout_threshold = view_timeout_ticks.max(2);
        let min_view_timeout_duration = interval.saturating_mul(timeout_threshold.min(u32::MAX as u64) as u32);

        while is_running.load(Ordering::Relaxed) {
            let woke_by_notify = tokio::select! {
                _ = sleep(interval) => false,
                _ = view_notify.notified() => true,
            };

            if !is_running.load(Ordering::Relaxed) {
                break;
            }

            // M-05: Pausar propuestas y timeouts mientras el shard secundario está en modo Idle
            if !shard_id.is_beacon() && is_idle.load(Ordering::Relaxed) {
                ticks_in_view = 0;
                view_entered_at = Instant::now();
                continue;
            }

            if woke_by_notify {
                let elapsed = last_proposal_instant.elapsed();
                if elapsed < min_block_interval {
                    sleep(min_block_interval - elapsed).await;
                }
            }

            round_counter += 1;

            let (is_validator, is_leader, current_view, my_id) = {
                let w = worker.lock().unwrap_or_else(|e| e.into_inner());
                let is_val = w.is_validator();
                let is_l = w.is_current_leader();
                let view = w.engine.pacemaker.current_view();
                let id = w.engine.my_id;
                (is_val, is_l, view, id)
            };

            // Un nodo completo observador (fuera del comité activo) sincroniza bloques sin participar en timeouts/propuestas BFT.
            if !is_validator {
                last_seen_view = current_view;
                ticks_in_view = 0;
                view_entered_at = Instant::now();
                continue;
            }

            // BFT-01 / AUD9-A06: Detectar si la vista avanzó desde el último tick.
            // Solo incrementar `ticks_in_view` en ticks reales del reloj (`!woke_by_notify`) para impedir
            // que ráfagas de transacciones disparen `TimeoutVote` prematuros en shards secundarios.
            if current_view == last_seen_view {
                if !woke_by_notify {
                    ticks_in_view = ticks_in_view.saturating_add(1);
                }
            } else {
                // La vista avanzó correctamente (bloque propuesto y votado)
                last_seen_view = current_view;
                ticks_in_view = 0;
                view_entered_at = Instant::now();
            }

            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            // AUD10-A01: Expirar la vista por tiempo real transcurrido (`view_entered_at.elapsed()`),
            // evitando starvation por `view_notify` continuo que impedía incrementar `ticks_in_view`.
            if view_entered_at.elapsed() >= min_view_timeout_duration {
                let (tv_opt, tc_opt, new_view, timed_out_leader) = {
                    let mut w = worker.lock().unwrap_or_else(|e| e.into_inner());
                    let old_view = w.engine.pacemaker.current_view();
                    let old_leader = w.engine.validator_set.select_leader(old_view).validator_id;
                    let tv_opt = w.engine.create_timeout_vote().ok();
                    let tc_opt = if let Some(ref tv) = tv_opt {
                        w.engine.handle_timeout_vote(tv.clone()).ok().flatten()
                    } else {
                        None
                    };
                    // Nunca avanzar de vista unilateralmente sin un TimeoutCertificate con quórum (>2/3).
                    // Si el comité es 1/1, nuestro propio TimeoutVote ya produce `Some(tc)` y avanza la vista.
                    let new_view = w.engine.pacemaker.current_view();
                    (tv_opt, tc_opt, new_view, old_leader)
                };
                if let Some(tv) = tv_opt {
                    let _ = network.broadcast_timeout_vote_for_topic(topic, tv).await;
                }
                if let Some(tc) = tc_opt {
                    let _ = network.broadcast_timeout_cert_for_topic(topic, tc).await;
                    println!(
                        "[BFT Timeout] Quórum de timeout alcanzado en Vista {} (Shard {}, líder: {}). Avanzando a Vista {}.",
                        current_view, shard_id, timed_out_leader, new_view
                    );
                } else {
                    println!(
                        "[BFT Timeout] Vista {} expiró (Shard {}, líder: {}). TimeoutVote emitido; esperando TimeoutCertificate (>2/3).",
                        current_view, shard_id, timed_out_leader
                    );
                }
                last_seen_view = new_view;
                ticks_in_view = 0;
                view_entered_at = Instant::now();
                continue;
            }

            if is_leader {
                if last_proposed_view != Some(current_view) {
                    println!(
                        "[BFT Pacemaker] Turno de liderazgo alcanzado en Vista {} (Validador: {})",
                        current_view, my_id
                    );

                    let (propose_res, new_height) = {
                        let mut w = worker.lock().unwrap_or_else(|e| e.into_inner());
                        let res = w.propose_and_vote(now);
                        (res, w.last_committed_height)
                    };
                    if shard_id.is_beacon() {
                        let _ = network.update_local_height(new_height).await;
                    }

                    match propose_res {
                        Ok((block, vote)) => {
                            let height = block.header.height;
                            let hash = block.block_hash();
                            println!(
                                "  [BFT] Bloque propuesto (Shard {}): #{} [Hash: {}] | Difundiendo propuesta y voto...",
                                shard_id, height, hash
                            );

                            let _ = network.broadcast_compact_block_for_topic(topic, &block).await;
                            let _ = network.broadcast_vote_for_topic(topic, vote).await;

                            last_proposed_view = Some(current_view);
                            last_proposal_instant = Instant::now();
                        }
                        Err(e) => {
                            println!("  [BFT] Error al generar propuesta de bloque: {}", e);
                        }
                    }
                } else {
                    println!(
                        "[BFT Pacemaker] Líder {} en Vista {} esperando quórum de votos de la red (timeout en {} tick(s))",
                        my_id, current_view, timeout_threshold.saturating_sub(ticks_in_view)
                    );
                }
            } else {
                let current_leader = {
                    let w = worker.lock().unwrap_or_else(|e| e.into_inner());
                    w.engine.validator_set.select_leader(current_view).validator_id
                };

                println!(
                    "[BFT Pacemaker] Vista {} | Esperando propuesta del líder {} (timeout en {} tick(s))",
                    current_view, current_leader, timeout_threshold.saturating_sub(ticks_in_view)
                );
            }

            if let Some(limit) = max_rounds {
                if round_counter >= limit {
                    println!("[BFT Pacemaker] Límite de {} rondas alcanzado. Finalizando daemon ordenadamente...", limit);
                    is_running.store(false, Ordering::Relaxed);
                    break;
                }
            }
        }
    }
}
