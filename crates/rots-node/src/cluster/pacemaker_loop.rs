//! Bucle del Pacemaker que controla turnos de liderazgo, cadencia temporal y timeouts.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rots_network::NetworkHandle;
use tokio::time::sleep;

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
        let mut round_counter: u64 = 0;
        let interval = Duration::from_secs(block_time_secs.max(1));

        // BFT-01: Rastrear progreso de vista para detectar líderes caídos
        let mut last_seen_view = {
            let w = worker.lock().unwrap_or_else(|e| e.into_inner());
            w.engine.pacemaker.current_view()
        };
        let mut ticks_in_view: u64 = 0;
        let mut last_proposed_view: Option<rots_consensus_types::ViewNumber> = None;
        let timeout_threshold = view_timeout_ticks.max(2);

        while is_running.load(Ordering::Relaxed) {
            sleep(interval).await;

            if !is_running.load(Ordering::Relaxed) {
                break;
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
                continue;
            }

            // BFT-01: Detectar si la vista avanzó desde el último tick
            if current_view == last_seen_view {
                ticks_in_view += 1;
            } else {
                // La vista avanzó correctamente (bloque propuesto y votado)
                last_seen_view = current_view;
                ticks_in_view = 0;
            }

            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            // PACE-CRIT-01: Verificación unificada de Timeout de Vista con quórum real (sin avance unilateral)
            if ticks_in_view >= timeout_threshold {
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
                    let _ = network.broadcast_timeout_vote(tv).await;
                }
                if let Some(tc) = tc_opt {
                    let _ = network.broadcast_timeout_cert(tc).await;
                    println!(
                        "[BFT Timeout] Quórum de timeout alcanzado en Vista {} (líder: {}). Avanzando a Vista {}.",
                        current_view, timed_out_leader, new_view
                    );
                } else {
                    println!(
                        "[BFT Timeout] Vista {} expiró (líder: {}). TimeoutVote emitido; esperando TimeoutCertificate (>2/3).",
                        current_view, timed_out_leader
                    );
                }
                last_seen_view = new_view;
                ticks_in_view = 0;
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
                    let _ = network.update_local_height(new_height).await;

                    match propose_res {
                        Ok((block, vote)) => {
                            let height = block.header.height;
                            let hash = block.block_hash();
                            println!(
                                "  [BFT] Bloque propuesto: #{} [Hash: {}] | Difundiendo propuesta y voto...",
                                height, hash
                            );

                            let _ = network.broadcast_compact_block(&block).await;
                            let _ = network.broadcast_vote(vote).await;

                            last_proposed_view = Some(current_view);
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
