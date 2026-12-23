//! Orquestador dinámico de Sharding Elástico (*On-Demand Elastic Sharding*) con *Lazy / Idle Shards*.
//!
//! Responsabilidades:
//! 1. Mantener `ShardControlState` determinista actualizado en cada bloque finalizado de Shard 0 (Beacon).
//! 2. Instanciar dinámicamente `BftEngine` + `ConsensusWorker` + `PacemakerLoop` para shards `1..S-1`
//!    al dispararse `Splitting` y activarse `Sharded` en frontera de época (con `split_utxo_set` +
//!    subcomités A-Res Q60).
//! 3. Gestionar transiciones `Active <-> Idle` sin destruir estado en disco ni en memoria, despertando
//!    inmediatamente cualquier shard dormido al recibir TXs o `CrossShardReceipt`.
//! 4. Enrutar `CrossShardReceipt` entre shards y recolectar `ShardHeaderAnchor` para anclaje en Shard 0.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rots_consensus_bft::BftEngine;
use rots_consensus_types::{
    CrossShardReceipt, ProvenCrossShardReceipt, QuorumCertificate, ShardActivity,
    ShardControlState, ShardHeaderAnchor, ShardId, ShardPhase, ValidatorSet, ViewNumber,
};
use rots_crypto_hash::Hash512;
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_mempool::Mempool;
use rots_network::NetworkHandle;
use rots_staking::{StakeWeightedElection, ValidatorCandidate};
use rots_storage::{ChainMetadata, Database};
use rots_tx::{CoinbaseBuilder, Transaction};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{resplit_utxo_sets, shard_of_address, BlockApplicator, UtxoSet};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use super::consensus_worker::{ConsensusWorker, SharedConsensusWorker};
use super::pacemaker_loop::PacemakerLoop;

/// Contexto de ejecución de un shard individual (`0..S-1`).
pub struct ShardRuntime {
    pub shard_id: ShardId,
    pub worker: SharedConsensusWorker,
    pub utxo_set: Arc<Mutex<UtxoSet>>,
    pub mempool: Arc<Mutex<Mempool>>,
    pub activity: ShardActivity,
    pub pending_incoming_receipts: Vec<ProvenCrossShardReceipt>,
    pub last_height: BlockHeight,
    pub last_anchor: Option<ShardHeaderAnchor>,
    pub is_running: Arc<AtomicBool>,
    pub is_idle: Arc<AtomicBool>,
    pub view_notify: Arc<Notify>,
    pub pacemaker_task: Option<JoinHandle<()>>,
}

impl ShardRuntime {
    /// Arranca dinámicamente el `PacemakerLoop` reactivo para este shard sobre la red P2P.
    pub fn spawn_pacemaker(
        &mut self,
        network: NetworkHandle,
        block_time_secs: u64,
        view_timeout_ticks: u64,
    ) {
        if self.pacemaker_task.is_some() {
            return;
        }
        self.is_running.store(true, Ordering::SeqCst);
        self.is_idle
            .store(self.activity == ShardActivity::Idle, Ordering::SeqCst);
        let worker = Arc::clone(&self.worker);
        let is_running = Arc::clone(&self.is_running);
        let is_idle = Arc::clone(&self.is_idle);
        let notify = Arc::clone(&self.view_notify);
        let handle = tokio::spawn(async move {
            PacemakerLoop::run_reactive_with_timeout_and_idle(
                worker,
                network,
                block_time_secs,
                None,
                view_timeout_ticks,
                is_running,
                is_idle,
                notify,
            )
            .await;
        });
        self.pacemaker_task = Some(handle);
    }

    /// Detiene limpiamente el `PacemakerLoop` de este shard conservando íntegro su estado.
    pub fn stop_pacemaker(&mut self) {
        self.is_running.store(false, Ordering::SeqCst);
        self.view_notify.notify_one();
        if let Some(handle) = self.pacemaker_task.take() {
            handle.abort();
        }
    }
}

/// Orquestador central de shards dinámicos en el nodo ROTS.
pub struct ShardManager {
    pub control_state: ShardControlState,
    pub shards: BTreeMap<ShardId, ShardRuntime>,
    pub pending_anchors_for_beacon: Vec<ShardHeaderAnchor>,
    /// Raíces `outgoing_receipts_root` verificadas y ancladas por `(source_shard, source_height)`.
    pub anchored_receipts_roots: HashMap<(ShardId, BlockHeight), Hash512>,
    pub total_emission_blocks: BlockHeight,
}

impl ShardManager {
    /// Inicializa el `ShardManager` en modo `Monolithic` ($S = 1$) con el worker de Shard 0 (Beacon).
    pub fn new(
        beacon_worker: SharedConsensusWorker,
        beacon_utxo: Arc<Mutex<UtxoSet>>,
        beacon_mempool: Arc<Mutex<Mempool>>,
        min_validators_per_shard: usize,
        total_emission_blocks: BlockHeight,
    ) -> Self {
        let mut shards = BTreeMap::new();
        shards.insert(
            ShardId::BEACON,
            ShardRuntime {
                shard_id: ShardId::BEACON,
                worker: beacon_worker,
                utxo_set: beacon_utxo,
                mempool: beacon_mempool,
                activity: ShardActivity::Active,
                pending_incoming_receipts: Vec::new(),
                last_height: BlockHeight::GENESIS,
                last_anchor: None,
                is_running: Arc::new(AtomicBool::new(true)),
                is_idle: Arc::new(AtomicBool::new(false)),
                view_notify: Arc::new(Notify::new()),
                pacemaker_task: None,
            },
        );
        Self {
            control_state: ShardControlState::new(min_validators_per_shard),
            shards,
            pending_anchors_for_beacon: Vec::new(),
            anchored_receipts_roots: HashMap::new(),
            total_emission_blocks,
        }
    }

    #[inline]
    pub fn phase(&self) -> ShardPhase {
        self.control_state.phase
    }

    #[inline]
    pub fn active_shards(&self) -> u16 {
        self.control_state.active_shards
    }

    #[inline]
    pub fn is_shard_idle(&self, shard_id: ShardId) -> bool {
        self.control_state.is_shard_idle(shard_id)
    }

    /// Actualiza determinísticamente `ShardControlState` tras finalizar un bloque en Shard 0 (Beacon).
    ///
    /// Si se concreta una transición `Splitting -> Sharded` ($S \to 2S$) en frontera de época:
    /// 1. Ejecuta `split_utxo_set` determinista sobre el estado actual.
    /// 2. Sortea subcomités disjuntos y balanceados mediante `StakeWeightedElection::assign_shard_committees`.
    /// 3. Instancia dinámicamente `BftEngine` + `ConsensusWorker` (y opcionalmente `PacemakerLoop`)
    ///    para cada nuevo shard `1..S-1`.
    #[allow(clippy::too_many_arguments)]
    pub fn on_beacon_block_finalized<F>(
        &mut self,
        height: BlockHeight,
        tx_weight_bytes: usize,
        batch_sig_proof_bytes: usize,
        stark_tx_count: u64,
        candidates: &[ValidatorCandidate],
        epoch_seed: &Hash512,
        is_epoch_boundary: bool,
        mut shard_keypair_and_db_factory: F,
        network_opt: Option<(&NetworkHandle, u64, u64)>,
    ) -> Result<bool, String>
    where
        F: FnMut(ShardId, &ValidatorSet) -> Result<(MlDsa87KeyPair, Arc<Mutex<Database>>), String>,
    {
        let prev_shards = self.control_state.active_shards;
        let eligible_count = candidates.iter().filter(|c| c.is_eligible()).count();

        // Calcular la ocupación máxima reportada por los shards secundarios 1..prev_shards (M-02)
        let max_shard_occupancy_bps = (1..prev_shards)
            .filter_map(|s| self.control_state.shard_metrics.get(&ShardId(s)))
            .map(|m| m.ema_occupancy_bps)
            .max()
            .unwrap_or(0);

        let phase_changed = self.control_state.on_beacon_block_with_shard_occupancy(
            height,
            tx_weight_bytes,
            batch_sig_proof_bytes,
            stark_tx_count,
            max_shard_occupancy_bps,
            eligible_count,
            is_epoch_boundary,
        );

        let new_shards = self.control_state.active_shards;
        let mut control_state_dirty = phase_changed;

        if new_shards > prev_shards {
            // C-03: Persistir semilla determinista de la época del split en ShardControlState
            self.control_state.last_epoch_seed = *epoch_seed;
            control_state_dirty = true;

            // 1. Sortear subcomités A-Res Q60 balanceados para los `new_shards`
            let committees = StakeWeightedElection::assign_shard_committees(
                candidates,
                epoch_seed,
                new_shards,
                self.control_state.min_validators_per_shard,
            )
            .map_err(|e| format!("Error asignando subcomités multi-shard: {e}"))?;

            // 2. Re-particionar determinísticamente TODOS los shards previos mediante `resplit_utxo_sets`
            //    preservando 100 % del estado confidencial de Shard 0, AccountIndexRegistry y consumed_receipts (C-02).
            let mut prev_snapshots: Vec<UtxoSet> = Vec::with_capacity(prev_shards as usize);
            for s in 0..prev_shards {
                if let Some(rt) = self.shards.get(&ShardId(s)) {
                    let guard = rt.utxo_set.lock().unwrap_or_else(|e| e.into_inner());
                    prev_snapshots.push(guard.clone());
                }
            }
            let shard_refs: Vec<&UtxoSet> = prev_snapshots.iter().collect();
            let partitioned = resplit_utxo_sets(&shard_refs, new_shards)
                .map_err(|e| format!("Error ejecutando resplit_utxo_sets: {e}"))?;

            // 3. AUD17-C01 / AUD17-A03: Orden crash-consistent: primero persistir snapshots y ChainMetadata
            //    de TODOS los shards secundarios `1..new_shards` con `commit_atomic_checkpoint`,
            //    dejando intacto el estado de Shard 0 hasta el final.
            let mut prepared_new_shards: Vec<(
                ShardId,
                ValidatorSet,
                MlDsa87KeyPair,
                Arc<Mutex<Database>>,
            )> = Vec::new();
            for sid_u16 in 1..new_shards {
                let sid = ShardId(sid_u16);
                let committee = committees
                    .get(&sid)
                    .ok_or_else(|| format!("Subcomité faltante para {sid}"))?;

                if let Some(existing) = self.shards.get(&sid) {
                    let w = existing.worker.lock().unwrap_or_else(|e| e.into_inner());
                    let db_guard = w.db.lock().unwrap_or_else(|e| e.into_inner());
                    let existing_meta = db_guard
                        .load_metadata()
                        .map_err(|e| format!("Error cargando metadata de {sid}: {e}"))?;
                    let shard_meta = ChainMetadata {
                        genesis_hash: existing_meta
                            .as_ref()
                            .map(|m| m.genesis_hash)
                            .unwrap_or(Hash512::ZERO),
                        highest_height: existing_meta
                            .as_ref()
                            .map(|m| m.highest_height.max(height))
                            .unwrap_or(height),
                        highest_view: existing_meta
                            .as_ref()
                            .map(|m| m.highest_view)
                            .unwrap_or(ViewNumber::new(0)),
                        highest_qc: existing_meta
                            .as_ref()
                            .map(|m| m.highest_qc.clone())
                            .unwrap_or_else(rots_consensus_types::QuorumCertificate::genesis),
                    };
                    db_guard
                        .save_utxo_snapshot_staged(&partitioned[sid_u16 as usize], height.as_u64())
                        .map_err(|e| {
                            format!("Error persistiendo snapshot UTXO staged post-split de {sid}: {e}")
                        })?;
                    db_guard
                        .commit_atomic_checkpoint(height, Some(&shard_meta))
                        .map_err(|e| {
                            format!("Error consolidando checkpoint atómico post-split de {sid}: {e}")
                        })?;
                } else {
                    let (kp, db) = shard_keypair_and_db_factory(sid, committee)?;
                    {
                        let db_guard = db.lock().unwrap_or_else(|e| e.into_inner());
                        let existing_meta = db_guard
                            .load_metadata()
                            .map_err(|e| format!("Error cargando metadata inicial de {sid}: {e}"))?;
                        let shard_meta = ChainMetadata {
                            genesis_hash: existing_meta
                                .as_ref()
                                .map(|m| m.genesis_hash)
                                .unwrap_or(Hash512::ZERO),
                            highest_height: existing_meta
                                .as_ref()
                                .map(|m| m.highest_height.max(height))
                                .unwrap_or(height),
                            highest_view: existing_meta
                                .as_ref()
                                .map(|m| m.highest_view)
                                .unwrap_or(ViewNumber::new(0)),
                            highest_qc: existing_meta
                                .as_ref()
                                .map(|m| m.highest_qc.clone())
                                .unwrap_or_else(rots_consensus_types::QuorumCertificate::genesis),
                        };
                        // C-03 / AUD17-C01: Persistir atómicamente la partición UTXO + metadata inicial del nuevo shard
                        db_guard
                            .save_utxo_snapshot_staged(
                                &partitioned[sid_u16 as usize],
                                height.as_u64(),
                            )
                            .map_err(|e| {
                                format!("Error persistiendo snapshot UTXO inicial staged de {sid}: {e}")
                            })?;
                        db_guard
                            .commit_atomic_checkpoint(height, Some(&shard_meta))
                            .map_err(|e| {
                                format!("Error consolidando checkpoint atómico inicial de {sid}: {e}")
                            })?;
                    }
                    prepared_new_shards.push((sid, committee.clone(), kp, db));
                }
            }

            // 4. Persistir SHCS2 y SHCM1 en Shard 0 ANTES de conmutar su snapshot post-split (AUD17-C01 / AUD17-A03).
            if let Some(s0) = self.shards.get_mut(&ShardId::BEACON) {
                let mut pre_control_state = self.control_state.clone();
                pre_control_state.active_shards = new_shards;
                {
                    let mut w0 = s0.worker.lock().unwrap_or_else(|e| e.into_inner());
                    {
                        let db0 = w0.db.lock().unwrap_or_else(|e| e.into_inner());
                        db0.save_shard_control_state_at_height(&pre_control_state, height.as_u64())
                            .map_err(|e| {
                                format!("Error persistiendo SHCS2 staged antes de commit de Shard 0: {e}")
                            })?;
                        if new_shards > 1 {
                            db0.save_shard_committees_at_height(&committees, height.as_u64())
                                .map_err(|e| {
                                    format!("Error persistiendo SHCM1 staged antes de commit de Shard 0: {e}")
                                })?;
                        }
                        let existing_meta = db0
                            .load_metadata()
                            .map_err(|e| format!("Error cargando metadata de Shard 0: {e}"))?;
                        let meta0 = ChainMetadata {
                            genesis_hash: existing_meta
                                .as_ref()
                                .map(|m| m.genesis_hash)
                                .unwrap_or(Hash512::ZERO),
                            highest_height: existing_meta
                                .as_ref()
                                .map(|m| m.highest_height.max(height))
                                .unwrap_or(height),
                            highest_view: existing_meta
                                .as_ref()
                                .map(|m| m.highest_view)
                                .unwrap_or(ViewNumber::new(0)),
                            highest_qc: existing_meta
                                .as_ref()
                                .map(|m| m.highest_qc.clone())
                                .unwrap_or_else(rots_consensus_types::QuorumCertificate::genesis),
                        };
                        db0.save_utxo_snapshot_staged(&partitioned[0], height.as_u64())
                            .map_err(|e| {
                                format!("Error persistiendo snapshot UTXO post-split staged de Shard 0: {e}")
                            })?;
                        db0.commit_atomic_checkpoint(height, Some(&meta0))
                            .map_err(|e| {
                                format!("Error consolidando checkpoint atómico post-split de Shard 0: {e}")
                            })?;
                    }
                    w0.active_shards = new_shards;
                    w0.anchored_receipts_roots = self.anchored_receipts_roots.clone();
                    w0.shard_committees = committees.clone();
                    w0.purge_invalid_pending_shard_anchors();
                    if let Some(c0) = committees.get(&ShardId::BEACON) {
                        w0.engine.update_validator_set(c0.clone());
                    }
                }
                {
                    let mut u0 = s0.utxo_set.lock().unwrap_or_else(|e| e.into_inner());
                    *u0 = partitioned[0].clone();
                }
            }

            // 5. Conmutar shards secundarios existentes en memoria y arrancar los nuevos shards ya persistidos.
            for sid_u16 in 1..new_shards {
                let sid = ShardId(sid_u16);
                let committee = committees
                    .get(&sid)
                    .ok_or_else(|| format!("Subcomité faltante para {sid}"))?;
                if let Some(existing) = self.shards.get_mut(&sid) {
                    {
                        let mut u = existing.utxo_set.lock().unwrap_or_else(|e| e.into_inner());
                        *u = partitioned[sid_u16 as usize].clone();
                    }
                    {
                        let mut w = existing.worker.lock().unwrap_or_else(|e| e.into_inner());
                        w.active_shards = new_shards;
                        w.anchored_receipts_roots = self.anchored_receipts_roots.clone();
                        w.engine.update_validator_set(committee.clone());
                    }
                    existing.activity = ShardActivity::Active;
                    existing.is_idle.store(false, Ordering::SeqCst);
                    existing.view_notify.notify_one();
                }
            }
            for (sid, committee, kp, db) in prepared_new_shards {
                let sid_u16 = sid.as_u16();
                // Persistir SafetyRules en disco para shards 1..S-1 para impedir equivocación tras crash (AUD4-A06)
                let safety_dir = db.lock().unwrap_or_else(|e| e.into_inner()).shard_root_dir();
                let engine = BftEngine::new_for_shard_with_storage(
                    sid,
                    committee,
                    kp,
                    &safety_dir,
                )
                .map_err(|e| format!("Error inicializando BftEngine persistente para {sid}: {e}"))?;
                let utxo_arc = Arc::new(Mutex::new(partitioned[sid_u16 as usize].clone()));
                let mempool_arc = Arc::new(Mutex::new(Mempool::new(rots_mempool::MempoolConfig::default())));
                let mut cw = ConsensusWorker::new(
                    engine,
                    db,
                    Arc::clone(&utxo_arc),
                    Arc::clone(&mempool_arc),
                    self.total_emission_blocks,
                );
                cw.active_shards = new_shards;
                cw.anchored_receipts_roots = self.anchored_receipts_roots.clone();
                let worker = Arc::new(Mutex::new(cw));

                let mut runtime = ShardRuntime {
                    shard_id: sid,
                    worker,
                    utxo_set: utxo_arc,
                    mempool: mempool_arc,
                    activity: ShardActivity::Active,
                    pending_incoming_receipts: Vec::new(),
                    last_height: height,
                    last_anchor: None,
                    is_running: Arc::new(AtomicBool::new(true)),
                    is_idle: Arc::new(AtomicBool::new(false)),
                    view_notify: Arc::new(Notify::new()),
                    pacemaker_task: None,
                };

                if let Some((net, block_secs, timeout_ticks)) = network_opt {
                    runtime.spawn_pacemaker(net.clone(), block_secs, timeout_ticks);
                }
                self.shards.insert(sid, runtime);
            }

            // 5. Re-enrutar todos los `pending_incoming_receipts` de los shards previos hacia el nuevo shard
            //    de `recipient` SIN mutar `receipt.dest_shard` ni sobrescribir `anchored_receipts_roots` (AUD4-C03),
            //    preservando 100 % intactos `receipt_id()` y su `MerkleProof` contra el `ShardHeaderAnchor` on-chain.
            // AUD5-C02: Drenar tanto `rt.pending_incoming_receipts` como `w.pending_incoming_receipts`
            // de todos los shards previos para impedir pérdida de recibos ya sincronizados en un re-split `S -> 2S`.
            let mut all_pending_proven: Vec<ProvenCrossShardReceipt> = Vec::new();
            for s in 0..prev_shards {
                if let Some(rt) = self.shards.get_mut(&ShardId(s)) {
                    all_pending_proven.append(&mut rt.pending_incoming_receipts);
                    let mut w = rt.worker.lock().unwrap_or_else(|e| e.into_inner());
                    all_pending_proven.append(&mut w.pending_incoming_receipts);
                }
            }
            let mut seen_rids = std::collections::HashSet::with_capacity(all_pending_proven.len());
            for proven in all_pending_proven {
                if !seen_rids.insert(proven.receipt.receipt_id()) {
                    continue;
                }
                let target_shard = if proven.receipt.is_unbond_request {
                    ShardId::BEACON
                } else {
                    shard_of_address(&proven.receipt.recipient, new_shards)
                };
                self.wake_shard_if_idle(target_shard, height);
                if let Some(rt) = self.shards.get_mut(&target_shard) {
                    rt.pending_incoming_receipts.push(proven);
                    rt.view_notify.notify_one();
                }
            }
        } else if is_epoch_boundary && new_shards > 1 {
            // C-04: En toda frontera de época post-split (sin nuevo split), rotar determinísticamente
            // los subcomités de TODOS los shards 0..S-1 y actualizar `last_epoch_seed` + `w0.shard_committees`.
            let committees = StakeWeightedElection::assign_shard_committees(
                candidates,
                epoch_seed,
                new_shards,
                self.control_state.min_validators_per_shard,
            )
            .map_err(|e| format!("Error rotando subcomités multi-shard en frontera de época: {e}"))?;
            self.control_state.last_epoch_seed = *epoch_seed;
            control_state_dirty = true;

            if let Some(s0) = self.shards.get_mut(&ShardId::BEACON) {
                let mut w0 = s0.worker.lock().unwrap_or_else(|e| e.into_inner());
                w0.shard_committees = committees.clone();
                w0.purge_invalid_pending_shard_anchors();
                if let Some(c0) = committees.get(&ShardId::BEACON) {
                    w0.engine.update_validator_set(c0.clone());
                }
            }
            for sid_u16 in 1..new_shards {
                let sid = ShardId(sid_u16);
                if let (Some(rt), Some(committee)) = (self.shards.get_mut(&sid), committees.get(&sid)) {
                    let mut w = rt.worker.lock().unwrap_or_else(|e| e.into_inner());
                    w.engine.update_validator_set(committee.clone());
                }
            }
        } else if new_shards > 1 {
            // AUD5-A05: Si un validador fue slasheado a mitad de época en modo multi-shard,
            // expulsarlo inmediatamente de `w0.shard_committees` y del `ValidatorSet` del shard afectado.
            let slashed_ids: std::collections::HashSet<Hash512> = candidates
                .iter()
                .filter(|c| c.status == rots_staking::StakeStatus::Slashed)
                .map(|c| c.validator_id)
                .collect();
            if !slashed_ids.is_empty() {
                let mut updated_committees: Option<std::collections::BTreeMap<ShardId, ValidatorSet>> =
                    None;
                if let Some(s0) = self.shards.get_mut(&ShardId::BEACON) {
                    let mut w0 = s0.worker.lock().unwrap_or_else(|e| e.into_inner());
                    let mut any_changed = false;
                    let mut next_map = w0.shard_committees.clone();
                    for (sid, vs) in next_map.iter_mut() {
                        if vs.validators().iter().any(|v| slashed_ids.contains(&v.validator_id)) {
                            let filtered: Vec<_> = vs
                                .validators()
                                .iter()
                                .filter(|v| !slashed_ids.contains(&v.validator_id))
                                .cloned()
                                .collect();
                            if let Ok(new_vs) = ValidatorSet::new(filtered) {
                                *vs = new_vs;
                                any_changed = true;
                                if *sid == ShardId::BEACON {
                                    w0.engine.update_validator_set(vs.clone());
                                }
                            }
                        }
                    }
                    if any_changed {
                        w0.shard_committees = next_map.clone();
                        w0.purge_invalid_pending_shard_anchors();
                        updated_committees = Some(next_map);
                        // AUD6-A03: Marcar estado sucio para persistir inmediatamente los subcomités actualizados en disco
                        control_state_dirty = true;
                    }
                }
                if let Some(committees) = updated_committees {
                    for sid_u16 in 1..new_shards {
                        let sid = ShardId(sid_u16);
                        if let (Some(rt), Some(vs)) = (self.shards.get_mut(&sid), committees.get(&sid)) {
                            let mut w = rt.worker.lock().unwrap_or_else(|e| e.into_inner());
                            w.engine.update_validator_set(vs.clone());
                        }
                    }
                }
            }
        }

        Ok(control_state_dirty)
    }

    /// Determina el shard dueño de una transacción según la dirección de su primera entrada transparente.
    /// En `Monolithic` ($S = 1$) o para TXs confidenciales, retorna siempre `ShardId::BEACON` (0).
    pub fn route_transaction_shard(&self, tx: &Transaction) -> ShardId {
        let s = self.active_shards();
        if s <= 1 || tx.is_confidential() || tx.inputs.iter().any(|i| i.is_confidential()) {
            return ShardId::BEACON;
        }
        if let Some(first_in) = tx.inputs.first() {
            if !first_in.public_key.is_empty() {
                let addr = rots_crypto_hash::hash512(&first_in.public_key);
                return shard_of_address(&addr, s);
            }
        }
        ShardId::BEACON
    }

    /// Enruta e inserta una transacción en la mempool de su shard propietario,
    /// despertando inmediatamente al shard si se encontraba en estado `Idle`.
    pub fn submit_transaction(
        &mut self,
        tx: Transaction,
        height: BlockHeight,
        now: u64,
    ) -> Result<(ShardId, Hash512), String> {
        let target_shard = self.route_transaction_shard(&tx);

        // AUD5-M04: Validar e insertar primero en mempool antes de despertar un shard `Idle`.
        let (tx_id, view_notify) = {
            let rt = self
                .shards
                .get(&target_shard)
                .ok_or_else(|| format!("Shard destino {target_shard} no instanciado"))?;
            let tx_id = {
                let mut w = rt.worker.lock().unwrap_or_else(|e| e.into_inner());
                w.insert_mempool_tx(tx, now)
                    .map_err(|e| format!("Error insertando TX en mempool de {target_shard}: {e}"))?
            };
            (tx_id, Arc::clone(&rt.view_notify))
        };
        self.wake_shard_if_idle(target_shard, height);
        view_notify.notify_one();
        Ok((target_shard, tx_id))
    }

    /// Registra una raíz `outgoing_receipts_root` verificada para `(source_shard, source_height)`
    /// y la propaga a todos los `ConsensusWorker` activos.
    pub fn record_anchored_receipts_root(
        &mut self,
        source_shard: ShardId,
        source_height: BlockHeight,
        root: Hash512,
    ) {
        if root.is_zero() {
            return;
        }
        self.anchored_receipts_roots
            .insert((source_shard, source_height), root);
        for rt in self.shards.values() {
            let mut w = rt.worker.lock().unwrap_or_else(|e| e.into_inner());
            w.anchored_receipts_roots
                .insert((source_shard, source_height), root);
        }
    }

    /// Construye y verifica un `ShardHeaderAnchor` real respaldado por `StarkQcProof`
    /// (`ShardHeaderAnchor::new_stark_anchored`), registra su `outgoing_receipts_root` verificado
    /// y lo encola para anclaje en Shard 0 (reemplaza el stub sin QC real).
    #[allow(clippy::too_many_arguments)]
    pub fn register_finalized_shard_anchor(
        &mut self,
        shard_id: ShardId,
        height: BlockHeight,
        view: ViewNumber,
        block_hash: Hash512,
        state_root: Hash512,
        outgoing_receipts_root: Hash512,
        raw_qc: &QuorumCertificate,
        shard_committee: &ValidatorSet,
    ) -> Result<ShardHeaderAnchor, String> {
        let anchor = ShardHeaderAnchor::new_stark_anchored(
            shard_id,
            height,
            view,
            block_hash,
            state_root,
            outgoing_receipts_root,
            raw_qc,
            shard_committee,
        )
        .map_err(|e| format!("Error construyendo ShardHeaderAnchor STARK: {e}"))?;
        anchor
            .verify(shard_committee)
            .map_err(|e| format!("ShardHeaderAnchor inválido contra comité: {e}"))?;
        if !outgoing_receipts_root.is_zero() {
            self.record_anchored_receipts_root(shard_id, height, outgoing_receipts_root);
        }
        if let Some(rt) = self.shards.get_mut(&shard_id) {
            rt.last_anchor = Some(anchor.clone());
        }
        self.pending_anchors_for_beacon.push(anchor.clone());
        Ok(anchor)
    }

    /// Encola recibos cross-shard ya probados (`ProvenCrossShardReceipt`) en sus shards destino
    /// y despierta inmediatamente a los shards dormidos.
    pub fn enqueue_proven_cross_shard_receipts(
        &mut self,
        receipts: Vec<ProvenCrossShardReceipt>,
        height: BlockHeight,
    ) {
        for proven in receipts {
            let dest = if proven.receipt.is_unbond_request {
                ShardId::BEACON
            } else {
                shard_of_address(&proven.receipt.recipient, self.active_shards())
            };
            self.wake_shard_if_idle(dest, height);
            if let Some(rt) = self.shards.get_mut(&dest) {
                rt.pending_incoming_receipts.push(proven);
                rt.view_notify.notify_one();
            }
        }
    }

    /// Encola recibos cross-shard generando sus `MerkleProof` verificables y registrando su raíz anclada.
    pub fn enqueue_cross_shard_receipts(
        &mut self,
        receipts: Vec<CrossShardReceipt>,
        height: BlockHeight,
    ) {
        if receipts.is_empty() {
            return;
        }
        let source_shard = receipts[0].source_shard;
        let source_height = receipts[0].source_height;
        if let Ok((root, proven)) = CrossShardReceipt::prove_receipts_batch(&receipts) {
            self.record_anchored_receipts_root(source_shard, source_height, root);
            self.enqueue_proven_cross_shard_receipts(proven, height);
        }
    }

    /// Despierta un shard dormido (`Idle -> Active`) sin perder estado.
    pub fn wake_shard_if_idle(&mut self, shard_id: ShardId, height: BlockHeight) -> bool {
        let woke = self.control_state.wake_shard(shard_id, height);
        if let Some(rt) = self.shards.get_mut(&shard_id) {
            rt.activity = ShardActivity::Active;
            rt.is_idle.store(false, Ordering::SeqCst);
            if woke {
                rt.view_notify.notify_one();
            }
        }
        woke
    }

    /// Evalúa y actualiza la transición `Active <-> Idle` de un shard tras un bloque o ronda de calma.
    pub fn update_shard_activity(
        &mut self,
        shard_id: ShardId,
        height: BlockHeight,
        tx_weight_bytes: usize,
        batch_sig_proof_bytes: usize,
        stark_tx_count: u64,
    ) -> ShardActivity {
        let (pending_receipts, has_mempool_txs) = self
            .shards
            .get(&shard_id)
            .map(|rt| {
                let mp_len = rt.mempool.lock().unwrap_or_else(|e| e.into_inner()).len();
                (rt.pending_incoming_receipts.len() as u32, mp_len > 0)
            })
            .unwrap_or((0, false));

        let new_activity = self.control_state.on_shard_block_metrics(
            shard_id,
            height,
            tx_weight_bytes,
            batch_sig_proof_bytes,
            stark_tx_count,
            pending_receipts,
            has_mempool_txs,
        );
        if let Some(rt) = self.shards.get_mut(&shard_id) {
            rt.activity = new_activity;
            rt.is_idle
                .store(new_activity == ShardActivity::Idle, Ordering::SeqCst);
            if new_activity == ShardActivity::Active {
                rt.view_notify.notify_one();
            }
        }
        new_activity
    }

    /// Devuelve una instantánea de los pares `(UtxoSet, Mempool)` de todos los shards activos
    /// para sincronizar el servidor JSON-RPC multi-shard (CRIT-04).
    pub fn snapshot_rpc_shard_states(
        &self,
    ) -> BTreeMap<u16, (Arc<Mutex<UtxoSet>>, Arc<Mutex<Mempool>>)> {
        self.shards
            .iter()
            .map(|(sid, rt)| (sid.as_u16(), (Arc::clone(&rt.utxo_set), Arc::clone(&rt.mempool))))
            .collect()
    }

    /// Restaura el `ShardManager` desde un `ShardControlState` persistido en disco tras reinicio (CRIT-02).
    #[allow(clippy::too_many_arguments)]
    pub fn restore_from_persisted_state<F>(
        &mut self,
        persisted_state: ShardControlState,
        candidates: &[ValidatorCandidate],
        epoch_seed: &Hash512,
        beacon_height: BlockHeight,
        shard_keypair_and_db_factory: F,
        network_opt: Option<(&NetworkHandle, u64, u64)>,
    ) -> Result<(), String>
    where
        F: FnMut(ShardId, &ValidatorSet) -> Result<(MlDsa87KeyPair, Arc<Mutex<Database>>), String>,
    {
        self.restore_from_persisted_state_with_committees(
            persisted_state,
            None,
            candidates,
            epoch_seed,
            beacon_height,
            shard_keypair_and_db_factory,
            network_opt,
        )
    }

    /// Restaura `ShardControlState` usando los subcomités persistidos (`SHCM1`) si están disponibles
    /// para garantizar paridad exacta tras reinicios a mitad de época con slashing o cambios de stake (AUD6-A03).
    #[allow(clippy::too_many_arguments)]
    pub fn restore_from_persisted_state_with_committees<F>(
        &mut self,
        persisted_state: ShardControlState,
        persisted_committees: Option<std::collections::BTreeMap<ShardId, ValidatorSet>>,
        candidates: &[ValidatorCandidate],
        epoch_seed: &Hash512,
        beacon_height: BlockHeight,
        mut shard_keypair_and_db_factory: F,
        network_opt: Option<(&NetworkHandle, u64, u64)>,
    ) -> Result<(), String>
    where
        F: FnMut(ShardId, &ValidatorSet) -> Result<(MlDsa87KeyPair, Arc<Mutex<Database>>), String>,
    {
        self.control_state = persisted_state;
        let active = self.control_state.active_shards;
        if active <= 1 {
            return Ok(());
        }

        let committees = if let Some(mut saved) = persisted_committees {
            if saved.len() != active as usize
                || !(0..active).all(|s| saved.contains_key(&ShardId::new(s)))
            {
                return Err(format!(
                    "Subcomités persistidos (SHCM1) inconsistentes con active_shards={active}"
                ));
            }
            // Defensa en profundidad: filtrar cualquier validador marcado Slashed en el StakingPool actual
            let slashed_ids: std::collections::HashSet<Hash512> = candidates
                .iter()
                .filter(|c| c.status == rots_staking::StakeStatus::Slashed)
                .map(|c| c.validator_id)
                .collect();
            if !slashed_ids.is_empty() {
                for (sid, vs) in saved.iter_mut() {
                    if vs.validators().iter().any(|v| slashed_ids.contains(&v.validator_id)) {
                        let filtered: Vec<_> = vs
                            .validators()
                            .iter()
                            .filter(|v| !slashed_ids.contains(&v.validator_id))
                            .cloned()
                            .collect();
                        *vs = ValidatorSet::new(filtered).map_err(|e| {
                            format!("Subcomité persistido vacío tras filtrar slasheados en {sid}: {e}")
                        })?;
                    }
                }
            }
            saved
        } else {
            StakeWeightedElection::assign_shard_committees(
                candidates,
                epoch_seed,
                active,
                self.control_state.min_validators_per_shard,
            )
            .map_err(|e| format!("Error restaurando subcomités multi-shard: {e}"))?
        };

        // Actualizar Shard 0 con `active_shards` y `shard_committees`
        let beacon_utxo_snapshot = if let Some(s0) = self.shards.get(&ShardId::BEACON) {
            {
                let mut w0 = s0.worker.lock().unwrap_or_else(|e| e.into_inner());
                w0.active_shards = active;
                w0.shard_committees = committees.clone();
                w0.purge_invalid_pending_shard_anchors();
                if let Some(c0) = committees.get(&ShardId::BEACON) {
                    w0.engine.update_validator_set(c0.clone());
                }
            }
            s0.utxo_set.lock().unwrap_or_else(|e| e.into_inner()).clone()
        } else {
            return Err("Shard 0 (Beacon) no inicializado al restaurar ShardControlState".into());
        };

        let _ = beacon_utxo_snapshot;

        for sid_u16 in 1..active {
            let sid = ShardId(sid_u16);
            let committee = committees
                .get(&sid)
                .ok_or_else(|| format!("Subcomité faltante para {sid} al restaurar"))?;
            let activity = self
                .control_state
                .shard_metrics
                .get(&sid)
                .map(|m| m.activity)
                .unwrap_or(ShardActivity::Active);
            if let Some(rt) = self.shards.get_mut(&sid) {
                {
                    let mut w = rt.worker.lock().unwrap_or_else(|e| e.into_inner());
                    w.active_shards = active;
                    w.anchored_receipts_roots = self.anchored_receipts_roots.clone();
                    w.engine.update_validator_set(committee.clone());
                }
                rt.activity = activity;
                rt.is_idle
                    .store(activity == ShardActivity::Idle, Ordering::Relaxed);
                continue;
            }
            let (kp, db) = shard_keypair_and_db_factory(sid, committee)?;
            let safety_dir = db.lock().unwrap_or_else(|e| e.into_inner()).shard_root_dir();

            // AUD-A02 / AUD5-C01: Restauración estricta fail-closed del UtxoSet de cada shard secundario
            // usando `active` y `anchored_receipts_roots` (nunca WAL monolítico `active_shards = 1`).
            let restored_utxo = {
                let db_guard = db.lock().unwrap_or_else(|e| e.into_inner());
                let shard_highest = db_guard
                    .load_metadata()
                    .map_err(|e| format!("Error cargando metadata de {sid}: {e}"))?
                    .map(|m| m.highest_height)
                    .unwrap_or(BlockHeight::new(0));
                db_guard
                    .load_utxo_state_with_wal_for_shard_checked(
                        self.total_emission_blocks,
                        shard_highest,
                        active,
                        &mut self.anchored_receipts_roots,
                    )
                    .map(|(set, _)| set)
                    .map_err(|e| format!("Error crítico fail-closed restaurando UtxoSet de {sid}: {e}"))?
            };

            let engine = BftEngine::new_for_shard_with_storage(sid, committee.clone(), kp, &safety_dir)
                .map_err(|e| format!("Error restaurando BftEngine para {sid}: {e}"))?;
            let utxo_arc = Arc::new(Mutex::new(restored_utxo));
            let mempool_arc = Arc::new(Mutex::new(Mempool::new(rots_mempool::MempoolConfig::default())));
            let mut cw = ConsensusWorker::new(
                engine,
                db,
                Arc::clone(&utxo_arc),
                Arc::clone(&mempool_arc),
                self.total_emission_blocks,
            );
            cw.active_shards = active;
            cw.anchored_receipts_roots = self.anchored_receipts_roots.clone();
            let last_h = cw.last_committed_height.max(beacon_height);
            let worker = Arc::new(Mutex::new(cw));

            let mut runtime = ShardRuntime {
                shard_id: sid,
                worker,
                utxo_set: utxo_arc,
                mempool: mempool_arc,
                activity,
                pending_incoming_receipts: Vec::new(),
                last_height: last_h,
                last_anchor: None,
                is_running: Arc::new(AtomicBool::new(true)),
                is_idle: Arc::new(AtomicBool::new(activity == ShardActivity::Idle)),
                view_notify: Arc::new(Notify::new()),
                pacemaker_task: None,
            };
            if let Some((net, block_secs, timeout_ticks)) = network_opt {
                runtime.spawn_pacemaker(net.clone(), block_secs, timeout_ticks);
            }
            self.shards.insert(sid, runtime);
        }

        Ok(())
    }

    /// Orquesta en vivo todos los shards `0..S-1` tras cada bloque finalizado (CRIT-02 / CRIT-03):
    /// 1. Drena eventos de bloques finalizados de todos los shards y enruta `CrossShardReceipt` probados.
    /// 2. Construye/registra `ShardHeaderAnchor` de shards `1..S-1` y actualiza métricas `Active/Idle`.
    /// 3. Reenvía equivocaciones detectadas en shards `1..S-1` hacia `pending_shard_equivocations` de Shard 0.
    /// 4. Inyecta `pending_anchors_for_beacon` en Shard 0 y propaga `anchored_receipts_roots` a todos los shards.
    /// 5. Sincroniza `pending_incoming_receipts` hacia los `ConsensusWorker` destino para su inclusión en bloques.
    pub fn sync_live_shards(&mut self, beacon_height: BlockHeight) -> usize {
        let active = self.active_shards();
        if active <= 1 {
            return 0;
        }
        let mut processed_events = 0usize;

        // 1. Recolectar eventos de bloques finalizados y equivocaciones de todos los shards
        let shard_ids: Vec<ShardId> = self.shards.keys().copied().collect();
        let mut finalized_events = Vec::new();
        let mut forwarded_equivocations = Vec::new();
        for sid in &shard_ids {
            if let Some(rt) = self.shards.get(sid) {
                let mut w = rt.worker.lock().unwrap_or_else(|e| e.into_inner());
                finalized_events.extend(w.drain_finalized_shard_events());
                if !sid.is_beacon() {
                    forwarded_equivocations.extend(w.drain_equivocations_for_beacon());
                }
            }
        }

        // 2. Procesar cada bloque finalizado: recibos salientes, anclajes y actividad
        for ev in finalized_events {
            processed_events += 1;
            let outgoing_root = if !ev.outgoing_receipts.is_empty() {
                match CrossShardReceipt::prove_receipts_batch(&ev.outgoing_receipts) {
                    Ok((root, proven)) => {
                        if ev.shard_id.is_beacon() {
                            self.record_anchored_receipts_root(ev.shard_id, ev.height, root);
                        }
                        self.enqueue_proven_cross_shard_receipts(proven, beacon_height);
                        root
                    }
                    Err(_) => Hash512::ZERO,
                }
            } else {
                Hash512::ZERO
            };

            if !ev.shard_id.is_beacon() {
                // C-01: Construir ShardHeaderAnchor directamente desde BlockHeader + QC BFT real del subcomité
                // (funciona para cualquier comité multi-validador N >= 1 sin ronda P2P adicional).
                let anchor_opt = self.shards.get(&ev.shard_id).and_then(|rt| {
                    let w = rt.worker.lock().unwrap_or_else(|e| e.into_inner());
                    let committee = w.engine.validator_set.clone();
                    if let Ok(anchor) = ShardHeaderAnchor::from_block_header_qc(
                        ev.shard_id,
                        &ev.header,
                        &ev.qc,
                        &committee,
                    ) {
                        return Some(anchor);
                    }
                    let anchor_commit = ShardHeaderAnchor::compute_anchor_commit_hash(
                        ev.shard_id,
                        ev.height,
                        ev.view,
                        &ev.block_hash,
                        &ev.state_root,
                        &outgoing_root,
                    );
                    if ev.qc.block_hash == anchor_commit {
                        ShardHeaderAnchor::new_stark_anchored(
                            ev.shard_id,
                            ev.height,
                            ev.view,
                            ev.block_hash,
                            ev.state_root,
                            outgoing_root,
                            &ev.qc,
                            &committee,
                        )
                        .ok()
                    } else {
                        None
                    }
                });

                if let Some(anchor) = anchor_opt {
                    if let Some(rt) = self.shards.get_mut(&anchor.shard_id) {
                        rt.last_anchor = Some(anchor.clone());
                    }
                    if !self
                        .pending_anchors_for_beacon
                        .iter()
                        .any(|a| a.shard_id == anchor.shard_id && a.height == anchor.height)
                    {
                        self.pending_anchors_for_beacon.push(anchor);
                    }
                }
                self.update_shard_activity(
                    ev.shard_id,
                    ev.height,
                    ev.tx_weight_bytes,
                    ev.batch_sig_proof_bytes,
                    ev.stark_tx_count,
                );
                if let Some(rt) = self.shards.get_mut(&ev.shard_id) {
                    rt.last_height = ev.height;
                }
            }
        }

        // 3. Reenviar equivocaciones y anclajes pendientes hacia Shard 0, y recolectar nuevas raíces ancladas
        let new_beacon_roots: Vec<((ShardId, BlockHeight), Hash512)> =
            if let Some(s0) = self.shards.get(&ShardId::BEACON) {
                let mut w0 = s0.worker.lock().unwrap_or_else(|e| e.into_inner());
                for (sid, v1, v2) in forwarded_equivocations {
                    let dup = w0
                        .pending_shard_equivocations
                        .iter()
                        .any(|(es, ev1, _)| *es == sid && ev1.voter == v1.voter && ev1.view == v1.view);
                    if !dup {
                        w0.pending_shard_equivocations.push((sid, v1, v2));
                    }
                }
                for anchor in self.pending_anchors_for_beacon.drain(..) {
                    let dup = w0
                        .pending_shard_anchors
                        .iter()
                        .any(|a| a.shard_id == anchor.shard_id && a.height == anchor.height);
                    if !dup {
                        w0.pending_shard_anchors.push(anchor);
                    }
                }
                w0.anchored_receipts_roots
                    .iter()
                    .filter(|(k, _)| !self.anchored_receipts_roots.contains_key(*k))
                    .map(|(k, v)| (*k, *v))
                    .collect()
            } else {
                Vec::new()
            };

        for ((src_sid, src_h), root) in new_beacon_roots {
            self.record_anchored_receipts_root(src_sid, src_h, root);
        }

        // 4. Sincronizar recibos entrantes pendientes de cada ShardRuntime hacia su ConsensusWorker
        for rt in self.shards.values_mut() {
            if !rt.pending_incoming_receipts.is_empty() {
                let mut w = rt.worker.lock().unwrap_or_else(|e| e.into_inner());
                for proven in rt.pending_incoming_receipts.drain(..) {
                    let rid = proven.receipt.receipt_id();
                    if !w
                        .pending_incoming_receipts
                        .iter()
                        .any(|p| p.receipt.receipt_id() == rid)
                    {
                        w.pending_incoming_receipts.push(proven);
                    }
                }
            }
        }

        processed_events
    }

    /// Ejecuta un bloque completo en un shard específico (acreditando sus `pending_incoming_receipts`,
    /// aplicando TXs de su mempool, emitiendo recibos cross-shard salientes y generando `ShardHeaderAnchor`).
    /// Si el shard está `Idle` y no tiene TXs ni recibos pendientes, omite la producción de bloque (costo ~0).
    pub fn execute_shard_round(
        &mut self,
        shard_id: ShardId,
        height: BlockHeight,
        reward_address: Hash512,
    ) -> Result<Option<(Hash512, Vec<CrossShardReceipt>)>, String> {
        let active_shards = self.active_shards();
        let anchored_roots = self.anchored_receipts_roots.clone();
        let (txs, incoming) = {
            let rt = self
                .shards
                .get(&shard_id)
                .ok_or_else(|| format!("Shard {shard_id} no existe"))?;

            let mp_txs = {
                let mp = rt.mempool.lock().unwrap_or_else(|e| e.into_inner());
                mp.select_block_transactions(rots_consensus_types::MAX_BLOCK_WEIGHT_BYTES)
            };
            // AUD13-M04: Clonar únicamente recibos verificables contra raíces ya ancladas;
            // no drenar `pending_incoming_receipts` antes de confirmar `Ok(...)`.
            let applicable: Vec<ProvenCrossShardReceipt> = rt
                .pending_incoming_receipts
                .iter()
                .filter(|proven| {
                    anchored_roots
                        .get(&(proven.receipt.source_shard, proven.receipt.source_height))
                        .is_some_and(|root| proven.verify_against_root(root))
                })
                .take(rots_consensus_types::MAX_INCOMING_RECEIPTS_PER_BLOCK)
                .cloned()
                .collect();

            if rt.activity == ShardActivity::Idle && mp_txs.is_empty() && applicable.is_empty() {
                return Ok(None);
            }
            (mp_txs, applicable)
        };

        // Pre-calcular comisiones válidas para construir la Coinbase exacta
        let (_coinbase, tx_weight, stark_count, outgoing, state_root) = {
            let rt = self
                .shards
                .get_mut(&shard_id)
                .ok_or_else(|| format!("Shard {shard_id} no existe"))?;
            let mut utxo = rt.utxo_set.lock().unwrap_or_else(|e| e.into_inner());

            // Filtrar TXs válidas y calcular comisiones
            let mut sim = utxo.clone();
            let mut valid_incoming: Vec<ProvenCrossShardReceipt> =
                Vec::with_capacity(incoming.len());
            let mut rejected_ids: std::collections::HashSet<Hash512> =
                std::collections::HashSet::new();
            for proven in &incoming {
                if let Some(root) =
                    anchored_roots.get(&(proven.receipt.source_shard, proven.receipt.source_height))
                {
                    if proven.verify_against_root(root) {
                        match sim.apply_incoming_receipt(
                            &proven.receipt,
                            shard_id,
                            active_shards,
                            height,
                        ) {
                            Ok(_) => valid_incoming.push(proven.clone()),
                            Err(_) => {
                                rejected_ids.insert(proven.receipt.receipt_id());
                            }
                        }
                    }
                }
            }
            let mut valid_txs = Vec::with_capacity(txs.len());
            let mut total_fees = Amount::ZERO;
            for tx in txs {
                if let Ok((fee, _)) =
                    sim.apply_transaction_for_shard(&tx, height, false, shard_id, active_shards)
                {
                    if let Ok(nf) = total_fees.checked_add(fee) {
                        total_fees = nf;
                        valid_txs.push(tx);
                    }
                }
            }

            let subsidy = if shard_id.is_beacon() {
                rots_monetary::BlockRewardCalculator::block_reward(
                    height,
                    self.total_emission_blocks,
                )
                .map_err(|e| format!("Error subsidio: {e}"))?
            } else {
                Amount::ZERO
            };
            let total_reward = subsidy
                .checked_add(total_fees)
                .map_err(|e| format!("Overflow recompensa: {e}"))?;
            let cb = CoinbaseBuilder::build(height, total_reward, reward_address, b"rots_shard_blk")
                .map_err(|e| format!("Error coinbase: {e}"))?;

            let (_fees, outgoing) = BlockApplicator::apply_block_for_shard(
                &mut utxo,
                &cb,
                &valid_txs,
                &valid_incoming,
                height,
                self.total_emission_blocks,
                Amount::ZERO,
                None,
                shard_id,
                active_shards,
                &anchored_roots,
            )
            .map_err(|e| format!("Error aplicando bloque en {shard_id}: {e}"))?;

            // AUD13-M04 / AUD14-M03: Remover recibos aplicados con éxito y recibos rechazados en simulación.
            if !valid_incoming.is_empty() || !rejected_ids.is_empty() {
                let mut remove_ids = rejected_ids;
                for p in &valid_incoming {
                    remove_ids.insert(p.receipt.receipt_id());
                }
                rt.pending_incoming_receipts
                    .retain(|p| !remove_ids.contains(&p.receipt.receipt_id()));
            }

            // Limpiar TXs aplicadas de la mempool del shard
            {
                let mut mp = rt.mempool.lock().unwrap_or_else(|e| e.into_inner());
                mp.remove_mined_and_conflicting_transactions(&valid_txs);
            }

            let weight: usize = valid_txs.iter().map(|t| t.size_bytes()).sum();
            let count = valid_txs.len() as u64;
            let sroot = utxo.state_root();
            rt.last_height = height;
            (cb, weight, count, outgoing, sroot)
        };

        // Enrutar recibos salientes con sus MerkleProof verificables a sus shards destino
        if !outgoing.is_empty() {
            self.enqueue_cross_shard_receipts(outgoing.clone(), height);
        }

        // Actualizar actividad Active <-> Idle del shard
        self.update_shard_activity(shard_id, height, tx_weight, 0, stark_count);

        Ok(Some((state_root, outgoing)))
    }

    /// Calcula el suministro circulante total consolidado sumando todos los shards activos e inactivos
    /// más los recibos cross-shard en tránsito (debe conservarse exactamente ante splits y pagos cross-shard).
    pub fn total_supply_across_shards(&self) -> Amount {
        let mut total = Amount::ZERO;
        for rt in self.shards.values() {
            let u = rt.utxo_set.lock().unwrap_or_else(|e| e.into_inner());
            total = total.saturating_add(u.total_circulating_supply());
            for proven in &rt.pending_incoming_receipts {
                total = total.saturating_add(proven.receipt.amount);
            }
        }
        total
    }
}

impl Drop for ShardManager {
    fn drop(&mut self) {
        for rt in self.shards.values_mut() {
            rt.stop_pacemaker();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rots_consensus_types::{ValidatorInfo, K_IDLE_BLOCKS, SPLIT_WARMUP_BLOCKS};
    use rots_crypto_hash::hash512;
    use rots_crypto_pqc::PqcSignature;
    use rots_tx::{OutPoint, TxInput, TxOutput};
    use rots_utxo::UtxoEntry;

    fn make_keypair_in_shard(target_shard: u16, active_shards: u16) -> (MlDsa87KeyPair, Hash512) {
        loop {
            let kp = MlDsa87KeyPair::generate().unwrap();
            let addr = hash512(kp.public_key().as_bytes());
            if shard_of_address(&addr, active_shards) == ShardId(target_shard) {
                return (kp, addr);
            }
        }
    }

    fn sign_transparent_tx(
        kp: &MlDsa87KeyPair,
        outpoint: OutPoint,
        outputs: Vec<TxOutput>,
        shard_id: u16,
    ) -> Transaction {
        let pk_bytes = kp.public_key().as_bytes().to_vec();
        let mut tx = Transaction::new(
            1,
            vec![TxInput::new(outpoint, Vec::new(), pk_bytes)],
            outputs,
            BlockHeight::GENESIS,
        )
        .unwrap();
        let sh = tx.sighash_for_shard(0, shard_id).unwrap();
        let sig = kp.sign(sh.as_bytes()).unwrap();
        tx.inputs[0].signature = sig.to_bytes();
        tx
    }

    #[test]
    fn test_multishard_end_to_end_monolithic_split_cross_shard_idle_and_wakeup() {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(run_multishard_e2e_test)
            .unwrap()
            .join()
            .unwrap();
    }

    fn run_multishard_e2e_test() {
        // 1. Preparar 8 validadores elegibles (min_per_shard = 4 -> habilita split S=1 -> S=2)
        let mut val_kps = Vec::new();
        let mut candidates = Vec::new();
        let mut val_infos = Vec::new();
        for _ in 0..8 {
            let kp = MlDsa87KeyPair::generate().unwrap();
            let pk = kp.public_key().as_bytes().to_vec();
            let vid = hash512(&pk);
            candidates.push(ValidatorCandidate::new(
                vid,
                pk.clone(),
                Amount::from_allianz(1_000 * Amount::ATOMIC_UNITS_PER_TOKEN),
                0,
            ));
            val_infos.push(ValidatorInfo {
                validator_id: vid,
                public_key: pk,
                weight: 1_000,
            });
            val_kps.push(kp);
        }

        let initial_committee = ValidatorSet::new(val_infos).unwrap();
        let tmp_dir = std::env::temp_dir().join(format!(
            "rots_shard_mgr_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let db0 = Arc::new(Mutex::new(Database::open(tmp_dir.join("s0")).unwrap()));

        // Crear dos usuarios: Alice en Shard 0 y Bob en Shard 1 (cuando S=2)
        let (alice_kp, alice_addr) = make_keypair_in_shard(0, 2);
        let (bob_kp, bob_addr) = make_keypair_in_shard(1, 2);
        let (_carol_kp, carol_addr) = make_keypair_in_shard(1, 2);

        let mut utxo0 = UtxoSet::new();
        let op_alice = OutPoint::new(Hash512::from_bytes([0x01; 64]), 0);
        let op_bob = OutPoint::new(Hash512::from_bytes([0x02; 64]), 0);
        let init_alice = Amount::from_atomic(10_000_000);
        let init_bob = Amount::from_atomic(5_000_000);
        utxo0.insert(
            op_alice,
            UtxoEntry::new_regular(TxOutput::new(init_alice, alice_addr), BlockHeight::new(1)),
        );
        utxo0.insert(
            op_bob,
            UtxoEntry::new_regular(TxOutput::new(init_bob, bob_addr), BlockHeight::new(1)),
        );
        let initial_supply = utxo0.total_circulating_supply();
        assert_eq!(initial_supply, Amount::from_atomic(15_000_000));

        let utxo0_arc = Arc::new(Mutex::new(utxo0));
        let mp0_arc = Arc::new(Mutex::new(Mempool::new(rots_mempool::MempoolConfig::default())));
        let engine0 = BftEngine::new_for_shard(
            ShardId::BEACON,
            initial_committee,
            MlDsa87KeyPair::generate().unwrap(),
        );
        let worker0 = Arc::new(Mutex::new(ConsensusWorker::new(
            engine0,
            db0,
            Arc::clone(&utxo0_arc),
            Arc::clone(&mp0_arc),
            BlockHeight::new(100_000),
        )));

        let mut mgr = ShardManager::new(
            worker0,
            utxo0_arc,
            mp0_arc,
            4, // min_validators_per_shard = 4 en testnet
            BlockHeight::new(100_000),
        );

        // Arranca en Monolithic (S = 1)
        assert_eq!(mgr.phase(), ShardPhase::Monolithic);
        assert_eq!(mgr.active_shards(), 1);

        let seed = Hash512::from_bytes([0x77; 64]);
        let mut split_height = 0u64;

        // 2. Inyección de congestión sostenida (>=85% STARK TXs) dispara Splitting
        for h in 2..=60u64 {
            let changed = mgr
                .on_beacon_block_finalized(
                    BlockHeight::new(h),
                    0,
                    0,
                    6_000,
                    &candidates,
                    &seed,
                    false,
                    |sid, _| {
                        let db = Arc::new(Mutex::new(
                            Database::open(tmp_dir.join(format!("s{}", sid.as_u16()))).unwrap(),
                        ));
                        Ok((MlDsa87KeyPair::generate().unwrap(), db))
                    },
                    None,
                )
                .unwrap();
            if changed && mgr.phase() == ShardPhase::Splitting {
                split_height = h;
                break;
            }
        }
        assert_eq!(mgr.phase(), ShardPhase::Splitting);

        // 3. En frontera de época tras >= 16 bloques de warmup -> activa S = 2
        let activate_h = split_height + SPLIT_WARMUP_BLOCKS;
        let activated = mgr
            .on_beacon_block_finalized(
                BlockHeight::new(activate_h),
                0,
                0,
                6_000,
                &candidates,
                &seed,
                true,
                |sid, _| {
                    let db = Arc::new(Mutex::new(
                        Database::open(tmp_dir.join(format!("s{}", sid.as_u16()))).unwrap(),
                    ));
                    Ok((MlDsa87KeyPair::generate().unwrap(), db))
                },
                None,
            )
            .unwrap();
        assert!(activated);
        assert_eq!(mgr.phase(), ShardPhase::Sharded);
        assert_eq!(mgr.active_shards(), 2);
        assert_eq!(mgr.shards.len(), 2);
        assert_eq!(mgr.total_supply_across_shards(), initial_supply);

        // 4. Pago cross-shard (Alice en Shard 0 -> Bob en Shard 1) + pago intra-shard (Bob -> Carol en Shard 1)
        let cross_tx = sign_transparent_tx(
            &alice_kp,
            op_alice,
            vec![
                TxOutput::new(Amount::from_atomic(3_000_000), bob_addr), // cross-shard hacia Shard 1
                TxOutput::new(Amount::from_atomic(6_900_000), alice_addr), // cambio local Shard 0 (fee = 100_000)
            ],
            0,
        );
        let (routed_s, _) = mgr
            .submit_transaction(cross_tx, BlockHeight::new(activate_h + 1), 1000)
            .unwrap();
        assert_eq!(routed_s, ShardId(0));

        let intra_tx = sign_transparent_tx(
            &bob_kp,
            op_bob,
            vec![
                TxOutput::new(Amount::from_atomic(2_000_000), carol_addr), // intra-shard Shard 1
                TxOutput::new(Amount::from_atomic(2_900_000), bob_addr),   // cambio local Shard 1 (fee = 100_000)
            ],
            1,
        );
        let (routed_s1, _) = mgr
            .submit_transaction(intra_tx, BlockHeight::new(activate_h + 1), 1000)
            .unwrap();
        assert_eq!(routed_s1, ShardId(1));

        // Ejecutar ronda en Shard 0 (emite recibo cross-shard a Shard 1)
        let s0_res = mgr
            .execute_shard_round(ShardId(0), BlockHeight::new(activate_h + 1), alice_addr)
            .unwrap()
            .unwrap();
        assert_eq!(s0_res.1.len(), 1);
        assert_eq!(s0_res.1[0].dest_shard, ShardId(1));
        assert_eq!(s0_res.1[0].amount, Amount::from_atomic(3_000_000));

        // Ejecutar ronda en Shard 1 (acredita el recibo de Alice + aplica TX intra-shard de Bob)
        let s1_res = mgr
            .execute_shard_round(ShardId(1), BlockHeight::new(activate_h + 1), bob_addr)
            .unwrap()
            .unwrap();
        assert!(s1_res.1.is_empty());

        // Verificar conservación exacta del suministro (initial_supply + subsidio de 1 bloque de Shard 0)
        let expected_subsidy = rots_monetary::BlockRewardCalculator::block_reward(
            BlockHeight::new(activate_h + 1),
            BlockHeight::new(100_000),
        )
        .unwrap();
        assert_eq!(
            mgr.total_supply_across_shards(),
            initial_supply.checked_add(expected_subsidy).unwrap()
        );

        // Verificar que Bob en Shard 1 recibió los 3_000_000 del recibo + 2_900_000 de cambio + 100_000 de fee coinbase
        {
            let u1 = mgr.shards[&ShardId(1)].utxo_set.lock().unwrap();
            assert_eq!(u1.get_balance(&bob_addr), Amount::from_atomic(6_000_000));
            assert_eq!(u1.get_balance(&carol_addr), Amount::from_atomic(2_000_000));
            assert_eq!(u1.consumed_receipts().len(), 1);
        }

        // 5. Calma sostenida (K_IDLE_BLOCKS = 32 rondas vacías) -> Shard 1 pasa a Idle sin perder estado
        for i in 0..K_IDLE_BLOCKS as u64 {
            let h = BlockHeight::new(activate_h + 2 + i);
            mgr.execute_shard_round(ShardId(1), h, bob_addr).unwrap();
        }
        assert!(mgr.is_shard_idle(ShardId(1)));
        // En estado Idle, una ronda sin TXs ni recibos retorna None (costo 0)
        assert!(mgr
            .execute_shard_round(ShardId(1), BlockHeight::new(activate_h + 40), bob_addr)
            .unwrap()
            .is_none());

        // 6. Llega una nueva TX en Shard 1 -> despierta automáticamente Shard 1
        let bob_utxos = mgr.shards[&ShardId(1)]
            .utxo_set
            .lock()
            .unwrap()
            .get_utxos_for_address(&bob_addr);
        let (spend_op, spend_amt) = bob_utxos
            .into_iter()
            .find(|(_, amt)| *amt == Amount::from_atomic(3_000_000))
            .expect("UTXO acreditado por recibo cross-shard");
        let wake_tx = sign_transparent_tx(
            &bob_kp,
            spend_op,
            vec![TxOutput::new(
                spend_amt.checked_sub(Amount::from_atomic(10_000)).unwrap(),
                carol_addr,
            )],
            1,
        );
        let (routed_wake, _) = mgr
            .submit_transaction(wake_tx, BlockHeight::new(activate_h + 41), 2000)
            .unwrap();
        assert_eq!(routed_wake, ShardId(1));
        assert!(!mgr.is_shard_idle(ShardId(1)));

        // Ahora Shard 1 vuelve a producir bloque inmediatamente
        let woke_res = mgr
            .execute_shard_round(ShardId(1), BlockHeight::new(activate_h + 41), bob_addr)
            .unwrap();
        assert!(woke_res.is_some());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_consensus_worker_shard1_propose_vote_zero_subsidy_and_real_anchor() {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(run_shard1_worker_test)
            .unwrap()
            .join()
            .unwrap();
    }

    fn run_shard1_worker_test() {
        use rots_consensus_types::Vote;

        // Comité de 4 validadores en Shard 1
        let mut val_kps = Vec::new();
        let mut val_infos = Vec::new();
        for _ in 0..4 {
            let kp = MlDsa87KeyPair::generate().unwrap();
            let pk = kp.public_key().as_bytes().to_vec();
            let vid = hash512(&pk);
            val_infos.push(ValidatorInfo {
                validator_id: vid,
                public_key: pk,
                weight: 100,
            });
            val_kps.push((vid, kp));
        }
        let committee = ValidatorSet::new(val_infos).unwrap();
        let tmp_dir = std::env::temp_dir().join(format!(
            "rots_cw_s1_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        // Elegir el líder real de vista 1
        let leader_info = committee.select_leader(ViewNumber::new(1));
        let leader_idx = val_kps
            .iter()
            .position(|(vid, _)| *vid == leader_info.validator_id)
            .unwrap();

        let (bob_kp, bob_addr) = make_keypair_in_shard(1, 2);
        let (_carol_kp, carol_addr) = make_keypair_in_shard(1, 2);

        let mut utxo1 = UtxoSet::new();
        utxo1.account_index_mut().set_origin_shard(1);
        let op_bob = OutPoint::new(Hash512::from_bytes([0x55; 64]), 0);
        utxo1.insert(
            op_bob,
            UtxoEntry::new_regular(
                TxOutput::new(Amount::from_atomic(5_000_000), bob_addr),
                BlockHeight::new(1),
            ),
        );
        let utxo1_arc = Arc::new(Mutex::new(utxo1));
        let mp1_arc = Arc::new(Mutex::new(Mempool::new(rots_mempool::MempoolConfig::default())));
        let db1 = Arc::new(Mutex::new(Database::open_for_shard(&tmp_dir, 1).unwrap()));

        let mut engine1 = BftEngine::new_for_shard(
            ShardId(1),
            committee.clone(),
            val_kps[leader_idx].1.clone(),
        );
        engine1.reward_address = bob_addr;
        let mut cw1 = ConsensusWorker::new(
            engine1,
            db1,
            Arc::clone(&utxo1_arc),
            Arc::clone(&mp1_arc),
            BlockHeight::new(100_000),
        );
        cw1.active_shards = 2;

        // Insertar TX firmada para Shard 1 (fee = 50_000)
        let tx = sign_transparent_tx(
            &bob_kp,
            op_bob,
            vec![
                TxOutput::new(Amount::from_atomic(2_000_000), carol_addr),
                TxOutput::new(Amount::from_atomic(2_950_000), bob_addr),
            ],
            1,
        );
        cw1.insert_mempool_tx(tx, 1000).expect("insert TX en Shard 1");

        // Proponer y votar en Shard 1
        let (block, vote) = cw1.propose_and_vote(1001).expect("propose_and_vote en Shard 1");

        // 1. Verificar subsidio == 0 (coinbase solo cobra fee = 50_000)
        assert_eq!(
            block.coinbase().total_output_amount().unwrap(),
            Amount::from_atomic(50_000)
        );
        // 2. Verificar voto válido en dominio ShardId(1) y rechazado en ShardId(0)
        vote.verify_for_shard(&committee, ShardId(1))
            .expect("voto válido en Shard 1");
        assert!(vote.verify_for_shard(&committee, ShardId(0)).is_err());

        // 3. Formar QC real de Shard 1 (3 de 4 validadores) sobre `compute_anchor_commit_hash` (C-04)
        let anchor_commit = ShardHeaderAnchor::compute_anchor_commit_hash(
            ShardId(1),
            block.header.height,
            block.header.view,
            &block.block_hash(),
            &block.header.state_root,
            &Hash512::ZERO,
        );
        let digest = Vote::compute_digest_for_shard(
            &anchor_commit,
            block.header.view,
            block.header.height,
            ShardId(1),
        );
        let mut sigs = Vec::new();
        for (vid, kp) in val_kps.iter().take(3) {
            let s = kp.sign(digest.as_bytes()).unwrap();
            sigs.push((*vid, s.to_bytes()));
        }
        let raw_qc = QuorumCertificate {
            block_hash: anchor_commit,
            view: block.header.view,
            height: block.header.height,
            signatures: sigs,
        };

        let db0 = Arc::new(Mutex::new(Database::open(tmp_dir.join("s0")).unwrap()));
        let u0 = Arc::new(Mutex::new(UtxoSet::new()));
        let m0 = Arc::new(Mutex::new(Mempool::new(rots_mempool::MempoolConfig::default())));
        let e0 = BftEngine::new_for_shard(ShardId::BEACON, committee.clone(), MlDsa87KeyPair::generate().unwrap());
        let w0 = Arc::new(Mutex::new(ConsensusWorker::new(e0, db0, Arc::clone(&u0), Arc::clone(&m0), BlockHeight::new(100_000))));
        let mut mgr = ShardManager::new(w0, u0, m0, 4, BlockHeight::new(100_000));

        let anchor = mgr
            .register_finalized_shard_anchor(
                ShardId(1),
                block.header.height,
                block.header.view,
                block.block_hash(),
                block.header.state_root,
                Hash512::ZERO,
                &raw_qc,
                &committee,
            )
            .expect("registrar ShardHeaderAnchor con QC real");
        anchor.verify(&committee).expect("verificar anchor real de Shard 1");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_aud6_a03_mid_epoch_slashing_restart_restores_persisted_committees() {
        use rots_consensus_types::{ShardControlState, ValidatorInfo};
        use rots_staking::{StakeStatus, ValidatorCandidate};
        use rots_types::Amount;

        let tmp_dir = std::env::temp_dir().join(format!(
            "rots_aud6_a03_restart_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        // 8 validadores iniciales en 2 shards (4 por shard, min_validators_per_shard = 4)
        let mut candidates = Vec::new();
        let mut v_infos = Vec::new();
        for _ in 0..8 {
            let kp = MlDsa87KeyPair::generate().unwrap();
            let pk = kp.public_key().as_bytes().to_vec();
            let info = ValidatorInfo::from_public_key(pk.clone(), 100);
            candidates.push(ValidatorCandidate {
                validator_id: info.validator_id,
                public_key: pk,
                bonded_amount: Amount::from_rots(10_000).unwrap(),
                genesis_non_withdrawable_stake: Amount::ZERO,
                delegated_amount: Amount::ZERO,
                pending_rewards: Amount::ZERO,
                commission_bps: 500,
                status: StakeStatus::Active,
                registered_at_block: 0,
            });
            v_infos.push(info);
        }
        let mut persisted_committees = std::collections::BTreeMap::new();
        persisted_committees.insert(ShardId(0), ValidatorSet::new(v_infos[0..4].to_vec()).unwrap());
        persisted_committees.insert(ShardId(1), ValidatorSet::new(v_infos[4..8].to_vec()).unwrap());

        // Simular slashing a mitad de época sobre el validador 7 -> quedan 7 activos (< 2 * 4 = 8)
        candidates[7].status = StakeStatus::Slashed;

        let db0_raw = Database::open(tmp_dir.join("s0")).unwrap();
        db0_raw.save_shard_committees(&persisted_committees).unwrap();
        let loaded_committees = db0_raw.load_shard_committees().unwrap().unwrap();
        let db0 = Arc::new(Mutex::new(db0_raw));
        let u0 = Arc::new(Mutex::new(UtxoSet::new()));
        let m0 = Arc::new(Mutex::new(Mempool::new(rots_mempool::MempoolConfig::default())));
        let e0 = BftEngine::new_for_shard(ShardId::BEACON, loaded_committees[&ShardId(0)].clone(), MlDsa87KeyPair::generate().unwrap());
        let w0 = Arc::new(Mutex::new(ConsensusWorker::new(e0, Arc::clone(&db0), Arc::clone(&u0), Arc::clone(&m0), BlockHeight::new(100_000))));
        let mut mgr = ShardManager::new(w0, u0, m0, 4, BlockHeight::new(100_000));

        let mut control = ShardControlState::new(4);
        control.active_shards = 2;
        control.last_epoch_seed = Hash512::from_bytes([0x5Au8; 64]);

        // Sin subcomités persistidos, assign_shard_committees fallaría por 7 < 8; con SHCM1 restaura y filtra el slasheado
        mgr.restore_from_persisted_state_with_committees(
            control,
            Some(loaded_committees),
            &candidates,
            &Hash512::from_bytes([0x5Au8; 64]),
            BlockHeight::new(50),
            |sid, _vs| {
                let sdb = Database::open_for_shard(tmp_dir.join("s0"), sid.as_u16()).map_err(|e| e.to_string())?;
                Ok((MlDsa87KeyPair::generate().unwrap(), Arc::new(Mutex::new(sdb))))
            },
            None,
        )
        .expect("reinicio multi-shard con SHCM1 tras slashing a mitad de época debe tener éxito");

        let s1_vs = mgr.shards.get(&ShardId(1)).unwrap().worker.lock().unwrap().engine.validator_set.clone();
        assert_eq!(s1_vs.validators().len(), 3, "Validador slasheado debe quedar excluido del Shard 1");
        assert!(!s1_vs.validators().iter().any(|v| v.validator_id == v_infos[7].validator_id));

        drop(mgr);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
