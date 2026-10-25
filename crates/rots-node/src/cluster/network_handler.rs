//! Despachador de eventos de red P2P hacia el motor de consenso BFT.

use rots_consensus_types::Block;
use rots_network::{NetworkEvent, NetworkHandle, NetworkMessage};
use rots_types::BlockHeight;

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
                let local_height = {
                    let w = worker.lock().unwrap();
                    w.last_committed_height
                };
                if best_height > local_height {
                    let count = ((best_height.as_u64() - local_height.as_u64()).min(50)) as u32;
                    let start_height = BlockHeight::from(local_height.as_u64() + 1);
                    println!(
                        "  [Sync] Peer {} tiene altura #{}, local #{}. Solicitando lote de {} bloques desde #{}...",
                        addr, best_height, local_height, count, start_height
                    );
                    let _ = network.send_direct(addr, NetworkMessage::GetBlocks { start_height, count }).await;
                }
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
                let blocks: Vec<Block> = {
                    let w = worker.lock().unwrap();
                    let db = w.db.lock().unwrap();
                    let limit = (count as u64).min(50);
                    let mut list = Vec::new();
                    for offset in 0..limit {
                        let target_h = BlockHeight::from(start_height.as_u64() + offset);
                        if let Ok(b) = db.get_block_by_height(target_h) {
                            list.push(b);
                        } else {
                            break;
                        }
                    }
                    list
                };
                if !blocks.is_empty() {
                    println!("  [Sync] Transfiriendo {} bloques históricos a {}", blocks.len(), from);
                    let _ = network.send_direct(from, NetworkMessage::BlocksResponse { blocks }).await;
                }
            }
            NetworkEvent::BlocksReceived { blocks, from } => {
                let total = blocks.len();
                let mut applied = 0;
                let mut last_height = BlockHeight::GENESIS;
                {
                    let mut w = worker.lock().unwrap();
                    for block in &blocks {
                        match w.apply_historical_block(block) {
                            Ok(_) => {
                                applied += 1;
                                last_height = block.header.height;
                            }
                            Err(e) => {
                                eprintln!("  [Sync] Bloque #{} rechazado: {}", block.header.height, e);
                                break;
                            }
                        }
                    }
                }
                if applied > 0 {
                    println!(
                        "  [Sync] Sincronizados y persistidos {}/{} bloques desde {} (Nueva altura local: #{})",
                        applied, total, from, last_height
                    );
                    // Si se recibió el lote completo (50 bloques), solicitar automáticamente el siguiente lote
                    if total >= 50 && applied == total {
                        let next_start = BlockHeight::from(last_height.as_u64() + 1);
                        let _ = network.send_direct(from, NetworkMessage::GetBlocks { start_height: next_start, count: 50 }).await;
                    }
                }
            }
        }
    }
}
