//! Trabajador de consenso BFT que valida propuestas, gestiona votos y ejecuta commits en disco.

use std::sync::{Arc, Mutex};

use rots_consensus_bft::BftEngine;
use rots_consensus_types::{Block, QuorumCertificate, Vote};
use rots_crypto_hash::Hash512;
use rots_crypto_threshold::decryption::DecryptionShare;
use rots_mempool::{EncryptedMempoolEntry, InclusionList, Mempool, MempoolError};
use rots_storage::{ChainMetadata, Database};
use rots_tx::Transaction;
use rots_types::BlockHeight;
use rots_utxo::{BlockApplicator, UtxoSet};

/// Estado compartido del motor de consenso para el nodo validador.
pub struct ConsensusWorker {
    pub engine: BftEngine,
    pub db: Arc<Mutex<Database>>,
    pub utxo_set: Arc<Mutex<UtxoSet>>,
    pub mempool: Arc<Mutex<Mempool>>,
    pub total_emission_blocks: BlockHeight,
    pub last_committed_height: BlockHeight,
}

impl ConsensusWorker {
    pub fn new(
        engine: BftEngine,
        db: Arc<Mutex<Database>>,
        utxo_set: Arc<Mutex<UtxoSet>>,
        mempool: Arc<Mutex<Mempool>>,
        total_emission_blocks: BlockHeight,
    ) -> Self {
        let meta = db.lock().unwrap().load_metadata().ok().flatten();
        let last_committed_height = meta.map(|m| m.highest_height).unwrap_or(BlockHeight::GENESIS);

        Self {
            engine,
            db,
            utxo_set,
            mempool,
            total_emission_blocks,
            last_committed_height,
        }
    }

    /// Inserta y valida una transacción en la mempool contra el estado UTXO actual.
    pub fn insert_mempool_tx(&mut self, tx: Transaction, now: u64) -> Result<Hash512, MempoolError> {
        let utxo = self.utxo_set.lock().unwrap();
        let mut mempool = self.mempool.lock().unwrap();
        mempool.insert(tx, &utxo, self.last_committed_height, now)
    }

    /// Inserta una transacción cifrada en la mempool a ciegas y genera automáticamente nuestra cuota si poseemos clave de umbral.
    pub fn insert_encrypted_mempool_tx(
        &mut self,
        entry: EncryptedMempoolEntry,
    ) -> Result<Hash512, MempoolError> {
        let mut mempool = self.mempool.lock().unwrap();
        let blind_id = mempool.insert_encrypted(entry)?;

        // Si poseemos cuota privada por umbral, generamos y adjuntamos inmediatamente nuestra cuota DLEQ
        if self.engine.my_threshold_share.is_some() && self.engine.threshold_key_set.is_some() {
            if let Some(entry_mut) = mempool.get_encrypted_mut(&blind_id) {
                if let Ok(point) = entry_mut.payload.ephemeral_point() {
                    let mut rng = rand_core::OsRng;
                    if let Ok(share) = self.engine.generate_decryption_share(&point, &mut rng) {
                        if let Some(key_set) = &self.engine.threshold_key_set {
                            let _ = entry_mut.add_share(share, key_set);
                        }
                    }
                }
            }
        }

        Ok(blind_id)
    }

    /// Procesa una cuota de descifrado con prueba DLEQ recibida de la red para una transacción cifrada en mempool.
    pub fn handle_decryption_share(
        &mut self,
        blind_id: &Hash512,
        share: DecryptionShare,
        now: u64,
    ) -> Result<bool, String> {
        let key_set = match &self.engine.threshold_key_set {
            Some(ks) => ks.clone(),
            None => return Err("Conjunto de claves por umbral no configurado en el nodo".into()),
        };

        let threshold_reached = {
            let mut mempool = self.mempool.lock().unwrap();
            mempool
                .add_decryption_share(blind_id, share, &key_set)
                .map_err(|e| format!("Fallo al agregar cuota de descifrado: {}", e))?
        };

        // Si se alcanzó el umbral, intentamos promocionar la transacción a texto claro respetando el orden canónico: utxo_set -> mempool
        if threshold_reached {
            let utxo = self.utxo_set.lock().unwrap();
            let mut mempool = self.mempool.lock().unwrap();
            let pqc_dk = self.engine.pqc_decaps_key.as_ref();
            let _ = mempool.promote_encrypted_to_plain(
                blind_id,
                &utxo,
                self.last_committed_height,
                now,
                &key_set,
                pqc_dk,
            );
        }

        Ok(threshold_reached)
    }

    /// Escanea transacciones de la mempool a ciegas que ya cuentan con quórum de cuotas y las promociona a la mempool regular.
    pub fn process_ready_encrypted_transactions(&mut self, now: u64) -> Result<Vec<Hash512>, String> {
        let key_set = match &self.engine.threshold_key_set {
            Some(ks) => ks.clone(),
            None => return Ok(Vec::new()),
        };

        let ready_ids: Vec<Hash512> = {
            let mempool = self.mempool.lock().unwrap();
            mempool
                .encrypted_entries()
                .filter(|e| e.has_threshold_shares(key_set.threshold))
                .map(|e| e.blind_id)
                .collect()
        };

        let mut promoted = Vec::new();
        let utxo = self.utxo_set.lock().unwrap();
        let mut mempool = self.mempool.lock().unwrap();
        let pqc_dk = self.engine.pqc_decaps_key.as_ref();

        for blind_id in ready_ids {
            if let Ok(tx_id) = mempool.promote_encrypted_to_plain(
                &blind_id,
                &utxo,
                self.last_committed_height,
                now,
                &key_set,
                pqc_dk,
            ) {
                promoted.push(tx_id);
            }
        }

        Ok(promoted)
    }

    /// Comprueba si este nodo es el proponente legítimo para la vista actual.
    pub fn is_current_leader(&self) -> bool {
        let current_view = self.engine.pacemaker.current_view();
        let leader = self.engine.validator_set.select_leader(current_view);
        leader.validator_id == self.engine.my_id
    }

    /// Obtiene los bloques ancestros aún no finalizados (committed) entre `last_committed_height` y `parent_hash`
    /// ordenados ascendentemente por altura.
    pub fn get_uncommitted_ancestors(&self, parent_hash: &Hash512) -> Vec<Block> {
        let mut ancestors = Vec::new();
        let mut current_hash = *parent_hash;

        while !current_hash.is_zero() && !self.engine.committed_blocks().contains(&current_hash) {
            if let Some(b) = self.engine.state.get_block(&current_hash) {
                if b.header.height <= self.last_committed_height {
                    break;
                }
                ancestors.push(b.clone());
                current_hash = b.header.parent_hash;
            } else {
                break;
            }
        }

        ancestors.reverse();
        ancestors
    }

    /// Calcula el estado UTXO especulativo previo a la aplicación de un bloque que extiende `parent_hash`.
    pub fn compute_speculative_utxo_state(&self, parent_hash: &Hash512) -> Result<UtxoSet, String> {
        let mut state = self.utxo_set.lock().unwrap().clone();
        let ancestors = self.get_uncommitted_ancestors(parent_hash);

        for ancestor in ancestors {
            BlockApplicator::apply_block(
                &mut state,
                ancestor.coinbase(),
                ancestor.regular_transactions(),
                ancestor.header.height,
                self.total_emission_blocks,
            )
            .map_err(|e| format!("Fallo al aplicar ancestro {} en simulación: {}", ancestor.header.height, e))?;
        }

        Ok(state)
    }

    /// Construye una propuesta de bloque con su state_root real si somos el líder, firma nuestro propio voto y lo registra.
    pub fn propose_and_vote(&mut self, timestamp: u64) -> Result<(Block, Vote), String> {
        let parent_hash = self.engine.state.highest_qc.block_hash;
        let next_height = if let Some(parent_block) = self.engine.state.get_block(&parent_hash) {
            parent_block.header.height.next().unwrap_or(parent_block.header.height)
        } else {
            self.last_committed_height.next().unwrap_or(self.last_committed_height)
        };
        let crlist = InclusionList::default();

        let speculative_utxo = self.compute_speculative_utxo_state(&parent_hash)?;

        // Procesar y promocionar transacciones cifradas de la mempool a ciegas que ya cuentan con quórum DLEQ
        let _ = self.process_ready_encrypted_transactions(timestamp);

        let block = {
            let mempool = self.mempool.lock().unwrap();
            self.engine
                .propose_block_with_utxo(
                    next_height,
                    self.total_emission_blocks,
                    timestamp,
                    &mempool,
                    &crlist,
                    2_000_000,
                    Some(&speculative_utxo),
                )
                .map_err(|e| format!("Error al proponer bloque: {}", e))?
        };

        // Firmar nuestro propio voto para la propuesta
        let digest = Vote::compute_digest(&block.block_hash(), block.header.view, block.header.height);
        let signature = self
            .engine
            .my_keypair
            .sign(digest.as_bytes())
            .map_err(|e| format!("Error al firmar voto propio: {}", e))?;

        let my_vote = Vote {
            block_hash: block.block_hash(),
            view: block.header.view,
            height: block.header.height,
            voter: self.engine.my_id,
            signature: signature.as_bytes().to_vec(),
        };

        // Registramos nuestro propio voto en el motor y procesamos el QC si se alcanza quórum
        let qc_opt = self.handle_vote(my_vote.clone())?;
        if let Some(ref qc) = qc_opt {
            println!(
                "  [BFT Quórum] Certificado QC obtenido para Bloque #{} [Hash: {}]",
                block.header.height, qc.block_hash
            );
        }

        Ok((block, my_vote))
    }

    /// Procesa una propuesta recibida de otro validador, valida la transición de estado UTXO y emite nuestro voto si es válida.
    pub fn handle_proposal(&mut self, block: &Block) -> Result<Vote, String> {
        // 1. Validar la transición de estado sobre los ancestros y el estado UTXO especulativo
        {
            let mut speculative_utxo = self.compute_speculative_utxo_state(&block.header.parent_hash)?;
            BlockApplicator::apply_block(
                &mut speculative_utxo,
                block.coinbase(),
                block.regular_transactions(),
                block.header.height,
                self.total_emission_blocks,
            )
            .map_err(|e| format!("Transición de estado inválida para bloque {}: {}", block.header.height, e))?;

            let expected_state_root = speculative_utxo.state_root();
            if !block.header.state_root.is_zero() && block.header.state_root != expected_state_root {
                return Err(format!(
                    "Discrepancia de state_root en bloque {}: esperado {}, recibido {}",
                    block.header.height,
                    expected_state_root,
                    block.header.state_root
                ));
            }
        }

        let crlist = InclusionList::default();
        let vote = self
            .engine
            .handle_proposal(block, &crlist, 2_000_000)
            .map_err(|e| format!("Propuesta inválida: {}", e))?;

        // Registramos también nuestro propio voto y procesamos el QC si se alcanza quórum
        let qc_opt = self.handle_vote(vote.clone())?;
        if let Some(ref qc) = qc_opt {
            println!(
                "  [BFT Quórum] Certificado QC obtenido para Bloque #{} [Hash: {}]",
                block.header.height, qc.block_hash
            );
        }

        Ok(vote)
    }

    /// Procesa un voto recibido. Si se alcanza quórum, retorna el QuorumCertificate generado.
    /// Si se finaliza un bloque (2-chain commit), lo persiste en disco y ejecuta la transición de estado.
    pub fn handle_vote(&mut self, vote: Vote) -> Result<Option<QuorumCertificate>, String> {
        let qc_opt = self
            .engine
            .handle_vote(vote)
            .map_err(|e| format!("Error al procesar voto: {}", e))?;

        if let Some(ref qc) = qc_opt {
            if qc.view > self.engine.state.highest_qc.view {
                self.engine.state.highest_qc = qc.clone();
            }
            self.persist_committed_blocks()?;
            self.db.lock().unwrap().put_qc(qc).map_err(|e| format!("Fallo al guardar QC: {}", e))?;
        }

        Ok(qc_opt)
    }

    /// Procesa un QuorumCertificate recibido vía gossip.
    pub fn handle_qc(&mut self, qc: &QuorumCertificate) -> Result<(), String> {
        self.engine
            .safety
            .update_locked_qc(qc)
            .map_err(|e| format!("Fallo al actualizar locked_qc: {}", e))?;
        if qc.view > self.engine.state.highest_qc.view {
            self.engine.state.highest_qc = qc.clone();
        }
        self.engine.pacemaker.advance_to(qc.view.next());
        self.persist_committed_blocks()?;
        self.db.lock().unwrap().put_qc(qc).map_err(|e| format!("Fallo al guardar QC: {}", e))?;
        Ok(())
    }

    /// Persiste cualquier bloque que haya alcanzado finalidad irrevocable en disco,
    /// aplica la transición de estado definitiva al conjunto UTXO, elimina transacciones minadas de la mempool,
    /// guarda la instantánea UTXO en disco y actualiza los metadatos de la cadena.
    fn persist_committed_blocks(&mut self) -> Result<(), String> {
        let mut blocks_to_commit: Vec<Block> = self
            .engine
            .committed_blocks()
            .iter()
            .filter_map(|&h| self.engine.state.get_block(&h).cloned())
            .filter(|b| b.header.height > self.last_committed_height)
            .collect();
        blocks_to_commit.sort_by_key(|b| b.header.height);

        for block in blocks_to_commit {
            // 1. Aplicar atómicamente el bloque al conjunto UTXO en memoria y obtener copia para instantánea
            let utxo_snapshot = {
                let mut utxo_set = self.utxo_set.lock().unwrap();
                BlockApplicator::apply_block(
                    &mut utxo_set,
                    block.coinbase(),
                    block.regular_transactions(),
                    block.header.height,
                    self.total_emission_blocks,
                )
                .map_err(|e| format!("Fallo al aplicar bloque {} sobre estado UTXO: {}", block.header.height, e))?;
                utxo_set.clone()
            };

            // 2. Remover transacciones minadas de la mempool
            {
                let mut mempool = self.mempool.lock().unwrap();
                for tx in block.regular_transactions() {
                    let tx_id = tx.tx_id();
                    mempool.remove(&tx_id);
                }
            }

            // 3. Persistir bloque en disco, guardar instantánea UTXO y actualizar metadatos sin anidar locks de UTXO
            {
                let db = self.db.lock().unwrap();
                db.put_block(&block)
                    .map_err(|e| format!("Fallo al persistir bloque finalizado: {}", e))?;

                db.save_utxo_snapshot(&utxo_snapshot)
                    .map_err(|e| format!("Fallo al guardar instantánea UTXO en disco: {}", e))?;

                let genesis_hash = db
                    .load_metadata()
                    .ok()
                    .flatten()
                    .map(|m| m.genesis_hash)
                    .unwrap_or(Hash512::ZERO);

                let meta = ChainMetadata {
                    genesis_hash,
                    highest_height: block.header.height,
                    highest_view: block.header.view,
                    highest_qc: block.header.justify_qc.clone(),
                };
                db.save_metadata(&meta)
                    .map_err(|e| format!("Fallo al actualizar metadatos tras commit: {}", e))?;
            }

            let coinbase_reward = block
                .coinbase()
                .outputs
                .first()
                .map(|out| out.amount.to_string())
                .unwrap_or_else(|| "0".to_string());

            println!(
                "  [BFT Finalidad] Bloque #{} confirmado y sellado en disco | Hash: {} | Minado: {} ROTS",
                block.header.height,
                block.block_hash(),
                coinbase_reward
            );

            self.last_committed_height = block.header.height;
        }
        Ok(())
    }

    /// Aplica y persiste un bloque histórico validado durante la sincronización rápida (Catch-Up).
    pub fn apply_historical_block(&mut self, block: &Block) -> Result<(), String> {
        if block.header.height <= self.last_committed_height {
            return Ok(()); // Ya aplicado
        }
        let expected_height = BlockHeight::from(self.last_committed_height.as_u64() + 1);
        if block.header.height != expected_height {
            return Err(format!(
                "Bloque fuera de secuencia: esperado {}, recibido {}",
                expected_height,
                block.header.height
            ));
        }

        // 1. Validar y aplicar al conjunto UTXO
        let utxo_snapshot = {
            let mut utxo_set = self.utxo_set.lock().unwrap();
            BlockApplicator::apply_block(
                &mut utxo_set,
                block.coinbase(),
                block.regular_transactions(),
                block.header.height,
                self.total_emission_blocks,
            )
            .map_err(|e| format!("Fallo al aplicar bloque histórico {}: {}", block.header.height, e))?;
            utxo_set.clone()
        };

        // 2. Remover transacciones minadas de la mempool
        {
            let mut mempool = self.mempool.lock().unwrap();
            for tx in block.regular_transactions() {
                mempool.remove(&tx.tx_id());
            }
        }

        // 3. Persistir bloque en disco, guardar instantánea UTXO y actualizar metadatos
        {
            let db = self.db.lock().unwrap();
            db.put_block(block)
                .map_err(|e| format!("Fallo al persistir bloque histórico en disco: {}", e))?;

            db.save_utxo_snapshot(&utxo_snapshot)
                .map_err(|e| format!("Fallo al guardar instantánea UTXO: {}", e))?;

            let genesis_hash = db
                .load_metadata()
                .ok()
                .flatten()
                .map(|m| m.genesis_hash)
                .unwrap_or(Hash512::ZERO);

            let meta = ChainMetadata {
                genesis_hash,
                highest_height: block.header.height,
                highest_view: block.header.view,
                highest_qc: block.header.justify_qc.clone(),
            };
            db.save_metadata(&meta)
                .map_err(|e| format!("Fallo al actualizar metadatos tras sincronización: {}", e))?;
        }

        self.last_committed_height = block.header.height;
        if block.header.justify_qc.view > self.engine.state.highest_qc.view {
            self.engine.state.highest_qc = block.header.justify_qc.clone();
            self.engine.pacemaker.advance_to(block.header.justify_qc.view.next());
        }

        Ok(())
    }
}

pub type SharedConsensusWorker = Arc<Mutex<ConsensusWorker>>;
