//! Despachador de eventos de red P2P hacia el motor de consenso BFT.

use rots_network::{NetworkEvent, NetworkHandle};

use super::consensus_worker::SharedConsensusWorker;

/// Manejador de eventos de red para el nodo validador.
pub struct NetworkEventHandler;

impl NetworkEventHandler {
    /// Procesa un evento de red individual, interactúa con el motor de consenso y difunde respuestas.
    pub async fn handle_event(
        event: NetworkEvent,
        worker: &SharedConsensusWorker,
        network: &NetworkHandle,
    ) {
        match event {
            NetworkEvent::PeerConnected { addr, best_height } => {
                println!("  [P2P] Peer conectado: {} | Altura reportada: #{}", addr, best_height);
            }
            NetworkEvent::PeerDisconnected { addr } => {
                println!("  [P2P] Peer desconectado: {}", addr);
            }
            NetworkEvent::BlockReceived { block, from } => {
                let height = block.header.height;
                let hash = block.block_hash();
                let view = block.header.view;

                println!(
                    "  [BFT] Propuesta recibida: Bloque #{} (Vista {}) desde {} [Hash: {}]",
                    height, view, from, hash
                );

                let vote_res = {
                    let mut w = worker.lock().unwrap();
                    w.handle_proposal(&block)
                };

                match vote_res {
                    Ok(vote) => {
                        println!("  [BFT] Propuesta válida -> Emitiendo voto para Bloque #{}", height);
                        let _ = network.broadcast_vote(vote).await;
                    }
                    Err(e) => {
                        println!("  [BFT] Propuesta rechazada (seguridad): {}", e);
                    }
                }
            }
            NetworkEvent::VoteReceived { vote, from } => {
                let qc_opt = {
                    let mut w = worker.lock().unwrap();
                    w.handle_vote(vote.clone())
                };

                match qc_opt {
                    Ok(Some(qc)) => {
                        println!(
                            "  [BFT] ¡Quórum supermayoritario alcanzado para Bloque {}! Difundiendo QC a la red...",
                            qc.block_hash
                        );
                        let _ = network.broadcast_qc(qc).await;
                    }
                    Ok(None) => {
                        // Voto acumulado esperando quórum
                    }
                    Err(e) => {
                        println!("  [BFT] Voto inválido recibido de {}: {}", from, e);
                    }
                }
            }
            NetworkEvent::QcReceived { qc, from } => {
                println!(
                    "  [BFT] Certificado de Quórum (QC) recibido de {} para Bloque {} (Vista {})",
                    from, qc.block_hash, qc.view
                );
                let mut w = worker.lock().unwrap();
                let _ = w.handle_qc(&qc);
            }
            NetworkEvent::TxReceived { tx, from } => {
                let tx_id = tx.tx_id();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let res = {
                    let mut w = worker.lock().unwrap();
                    w.insert_mempool_tx(tx, now)
                };
                match res {
                    Ok(_) => println!("  [Mempool] Transacción válida recibida de {}: {}", from, tx_id),
                    Err(e) => println!("  [Mempool] Transacción rechazada de {}: {}", from, e),
                }
            }
            NetworkEvent::CrListReceived { cr_list, from } => {
                println!(
                    "  [Anti-Censura] crList recibida de {} con {} transacciones forzadas",
                    from,
                    cr_list.required_transactions.len()
                );
            }
            NetworkEvent::GetBlocksRequested { start_height, count, from } => {
                println!(
                    "  [Sync] Solicitud de sincronización de {}: {} bloques desde #{}",
                    from, count, start_height
                );
            }
            NetworkEvent::BlocksReceived { blocks, from } => {
                println!(
                    "  [Sync] Recibidos {} bloques de sincronización desde {}",
                    blocks.len(),
                    from
                );
            }
        }
    }
}
