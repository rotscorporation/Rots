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
        let mut round_counter: u64 = 0;
        let interval = Duration::from_secs(block_time_secs.max(1));

        while is_running.load(Ordering::Relaxed) {
            sleep(interval).await;

            if !is_running.load(Ordering::Relaxed) {
                break;
            }

            round_counter += 1;

            let (is_leader, current_view, my_id) = {
                let w = worker.lock().unwrap();
                let is_l = w.is_current_leader();
                let view = w.engine.pacemaker.current_view();
                let id = w.engine.my_id;
                (is_l, view, id)
            };

            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            if is_leader {
                println!(
                    "[BFT Pacemaker] Turno de liderazgo alcanzado en Vista {} (Validador: {})",
                    current_view, my_id
                );

                let propose_res = {
                    let mut w = worker.lock().unwrap();
                    w.propose_and_vote(now)
                };

                match propose_res {
                    Ok((block, vote)) => {
                        let height = block.header.height;
                        let hash = block.block_hash();
                        println!(
                            "  [BFT] Bloque propuesto: #{} [Hash: {}] | Difundiendo propuesta y voto...",
                            height, hash
                        );

                        let _ = network.broadcast_block(block).await;
                        let _ = network.broadcast_vote(vote).await;
                    }
                    Err(e) => {
                        println!("  [BFT] Error al generar propuesta de bloque: {}", e);
                    }
                }
            } else {
                // Nodo en modo validador esperando propuesta del líder
                let current_leader = {
                    let w = worker.lock().unwrap();
                    w.engine.validator_set.select_leader(current_view).validator_id
                };

                println!(
                    "[BFT Pacemaker] Vista {} | Esperando propuesta del líder {}",
                    current_view, current_leader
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
