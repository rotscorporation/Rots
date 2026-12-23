//! Trabajador de consenso BFT que valida propuestas, gestiona votos y ejecuta commits en disco.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use rots_consensus_bft::BftEngine;
use rots_consensus_types::{
    Block, ProvenCrossShardReceipt, QuorumCertificate, ShardHeaderAnchor, ShardId, ValidatorSet,
    Vote, MAX_BLOCK_WEIGHT_BYTES,
};
use rots_crypto_hash::{hash512_with_domain, Blake3XofHasher, Hash512};
use rots_crypto_threshold::decryption::DecryptionShare;
use rots_mempool::{
    EncryptedMempoolEntry, InclusionList, Mempool, MempoolError, SignedInclusionList,
};
use rots_monetary::BlockRewardCalculator;
use rots_staking::{EquivocationProof, StakingPool};
use rots_storage::{ChainMetadata, Database, PruningPolicy};
use rots_tx::{CoinbaseBuilder, Transaction};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{AccountLedgerState, BlockApplicator, UtxoOverlay, UtxoSet};

/// Dominio de separación para la raíz criptográfica de estado global (UTXO + Staking + Cuentas).
pub const DOMAIN_GLOBAL_STATE_ROOT: &[u8] = b"ROTS-GLOBAL-STATE-ROOT-V2";

/// Dominio de separación para la raíz determinista de entropía de época (`AUD14-C01`).
pub const DOMAIN_EPOCH_ENTROPY_ROOT: &[u8] = b"ROTS-EPOCH-ENTROPY-ROOT-V1";

/// Adquiere un `Mutex` sin pánico por envenenamiento (`PoisonError`).
#[inline]
fn lock_sync<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Calcula la raíz criptográfica determinista de la entropía acumulada de época
/// (`epoch_hashes` y `epoch_qc_entropy`) con separación de dominio explícita (`AUD14-C01`).
pub fn compute_epoch_entropy_root(
    epoch_hashes: &[Hash512],
    epoch_qc_entropy: &[Hash512],
) -> Hash512 {
    let mut hasher = Blake3XofHasher::new_with_domain(DOMAIN_EPOCH_ENTROPY_ROOT);
    hasher.update(&(epoch_hashes.len() as u64).to_le_bytes());
    for h in epoch_hashes {
        hasher.update(h.as_bytes());
    }
    hasher.update(&(epoch_qc_entropy.len() as u64).to_le_bytes());
    for h in epoch_qc_entropy {
        hasher.update(h.as_bytes());
    }
    hasher.finalize_512()
}

/// AUD18-M01: Inicia el unbonding de un validador o, si no es candidato registrado,
/// inicia el undelegate determinista de todas sus delegaciones activas.
fn apply_unbond_for_address(
    pool: &mut rots_staking::StakingPool,
    addr: &Hash512,
    height: u64,
) -> bool {
    match pool.start_unbonding(addr, height) {
        Ok(()) => true,
        Err(rots_staking::StakingError::CandidateNotFound(_)) => {
            let mut active_delegations: Vec<(Hash512, Amount)> = pool
                .all_delegations()
                .into_iter()
                .filter(|d| d.delegator == *addr && !d.amount.is_zero())
                .map(|d| (d.validator_id, d.amount))
                .collect();
            active_delegations.sort_unstable_by_key(|(v, _)| *v);
            let mut mutated = false;
            for (vid, amount) in active_delegations {
                if pool.undelegate(*addr, &vid, amount, height).is_ok() {
                    mutated = true;
                }
            }
            mutated
        }
        Err(_) => false,
    }
}

/// Calcula la raíz criptográfica global del estado del bloque comprometiendo UTXO, StakingPool,
/// AccountLedgerState y (opcionalmente) la raíz de entropía de época (`AUD14-C01`).
/// Si ni staking, ni cuentas, ni entropía están habilitados (tests aislados), retorna `utxo_root`.
pub fn compute_global_state_root_with_entropy(
    utxo_root: Hash512,
    staking_root: Option<Hash512>,
    account_root: Option<Hash512>,
    epoch_entropy_root: Option<Hash512>,
) -> Hash512 {
    match (staking_root, account_root, epoch_entropy_root) {
        (None, None, None) => utxo_root,
        (st, ac, Some(ent)) => {
            let mut buf = [0u8; 256];
            buf[0..64].copy_from_slice(utxo_root.as_bytes());
            buf[64..128].copy_from_slice(st.unwrap_or(Hash512::ZERO).as_bytes());
            buf[128..192].copy_from_slice(ac.unwrap_or(Hash512::ZERO).as_bytes());
            buf[192..256].copy_from_slice(ent.as_bytes());
            hash512_with_domain(DOMAIN_GLOBAL_STATE_ROOT, &buf)
        }
        (st, ac, None) => {
            let mut buf = [0u8; 192];
            buf[0..64].copy_from_slice(utxo_root.as_bytes());
            buf[64..128].copy_from_slice(st.unwrap_or(Hash512::ZERO).as_bytes());
            buf[128..192].copy_from_slice(ac.unwrap_or(Hash512::ZERO).as_bytes());
            hash512_with_domain(DOMAIN_GLOBAL_STATE_ROOT, &buf)
        }
    }
}

/// Dominio BLAKE3-512 para el compromiso criptográfico de metadatos multi-shard (`SHCS2`/`SHCM1`/`ANCR`).
const DOMAIN_SHARD_META_ROOT: &[u8] = b"ROTS-SHARD-META-ROOT-V1";

/// Calcula el compromiso criptográfico determinista de los metadatos multi-shard
/// (`active_shards`, `shard_committees`, `anchored_receipts_roots`) para vincularlos
/// a `hdr.state_root` cuando `active_shards > 1 || !shard_committees.is_empty() || !anchored_roots.is_empty()`.
pub fn compute_shard_meta_commitment(
    active_shards: u16,
    shard_committees: &BTreeMap<ShardId, ValidatorSet>,
    anchored_roots: &HashMap<(ShardId, BlockHeight), Hash512>,
) -> Option<Hash512> {
    if active_shards <= 1 && shard_committees.is_empty() && anchored_roots.is_empty() {
        return None;
    }
    let mut hasher = rots_crypto_hash::Blake3XofHasher::new_with_domain(DOMAIN_SHARD_META_ROOT);
    hasher.update(&active_shards.to_le_bytes());

    let shcm_count = u32::try_from(shard_committees.len()).unwrap_or(u32::MAX);
    hasher.update(&shcm_count.to_le_bytes());
    for (sid, vs) in shard_committees {
        hasher.update(&sid.as_u16().to_le_bytes());
        let vals = vs.validators();
        let vcount = u32::try_from(vals.len()).unwrap_or(u32::MAX);
        hasher.update(&vcount.to_le_bytes());
        for v in vals {
            hasher.update(v.validator_id.as_bytes());
            hasher.update(&v.weight.to_le_bytes());
            let pk_len = u32::try_from(v.public_key.len()).unwrap_or(u32::MAX);
            hasher.update(&pk_len.to_le_bytes());
            hasher.update(&v.public_key);
        }
    }

    let mut sorted_ancr: Vec<(u16, u64, Hash512)> = anchored_roots
        .iter()
        .map(|((sid, h), r)| (sid.as_u16(), h.as_u64(), *r))
        .collect();
    sorted_ancr.sort_unstable_by_key(|(sid, h, _)| (*sid, *h));
    let ancr_count = u32::try_from(sorted_ancr.len()).unwrap_or(u32::MAX);
    hasher.update(&ancr_count.to_le_bytes());
    for (sid, h, root) in sorted_ancr {
        hasher.update(&sid.to_le_bytes());
        hasher.update(&h.to_le_bytes());
        hasher.update(root.as_bytes());
    }

    Some(hasher.finalize_512())
}

/// Combina `base_global_root` con el compromiso opcional de metadatos multi-shard.
/// Si `shard_meta_root` es `None`, retorna `base_global_root` sin cambios (100% compatible con modo monolítico).
pub fn apply_shard_meta_commitment(
    base_global_root: Hash512,
    shard_meta_root: Option<Hash512>,
) -> Hash512 {
    match shard_meta_root {
        None => base_global_root,
        Some(meta_root) => {
            let mut buf = [0u8; 128];
            buf[0..64].copy_from_slice(base_global_root.as_bytes());
            buf[64..128].copy_from_slice(meta_root.as_bytes());
            hash512_with_domain(DOMAIN_GLOBAL_STATE_ROOT, &buf)
        }
    }
}

/// Calcula el compromiso de metadatos multi-shard tras aplicar un bloque del Beacon.
/// En modo monolítico (`active_shards == 1`, `shard_committees` y `anchored_roots` vacíos) retorna `None`.
fn compute_post_block_shard_meta_commitment(
    shard_id: ShardId,
    active_shards: u16,
    shard_committees: &BTreeMap<ShardId, ValidatorSet>,
    anchored_roots: &HashMap<(ShardId, BlockHeight), Hash512>,
    block_height: BlockHeight,
    outgoing_receipts_root: Hash512,
    shard_anchors: &[ShardHeaderAnchor],
) -> Option<Hash512> {
    if !shard_id.is_beacon()
        || (active_shards <= 1 && shard_committees.is_empty() && anchored_roots.is_empty())
    {
        return None;
    }
    let has_new_anchor = !outgoing_receipts_root.is_zero()
        || shard_anchors
            .iter()
            .any(|a| !a.outgoing_receipts_root.is_zero());
    if !has_new_anchor {
        return compute_shard_meta_commitment(active_shards, shard_committees, anchored_roots);
    }
    let mut post_anchors = anchored_roots.clone();
    if !outgoing_receipts_root.is_zero() {
        post_anchors.insert((ShardId::BEACON, block_height), outgoing_receipts_root);
    }
    for anchor in shard_anchors {
        if !anchor.outgoing_receipts_root.is_zero() {
            post_anchors.insert(
                (anchor.shard_id, anchor.height),
                anchor.outgoing_receipts_root,
            );
        }
    }
    compute_shard_meta_commitment(active_shards, shard_committees, &post_anchors)
}

/// Calcula la raíz criptográfica global del estado del bloque comprometiendo UTXO, StakingPool y AccountLedgerState
/// (cierra C-UTXO-03). Si ni staking ni cuentas están habilitados (tests aislados), retorna `utxo_root`.
pub fn compute_global_state_root(
    utxo_root: Hash512,
    staking_root: Option<Hash512>,
    account_root: Option<Hash512>,
) -> Hash512 {
    compute_global_state_root_with_entropy(utxo_root, staking_root, account_root, None)
}

/// Estado compartido del motor de consenso para el nodo validador.
pub struct ConsensusWorker {
    pub engine: BftEngine,
    pub db: Arc<Mutex<Database>>,
    pub utxo_set: Arc<Mutex<UtxoSet>>,
    pub mempool: Arc<Mutex<Mempool>>,
    pub total_emission_blocks: BlockHeight,
    pub last_committed_height: BlockHeight,
    pub account_state: Option<Arc<Mutex<AccountLedgerState>>>,
    pub pruning_policy: Option<PruningPolicy>,
    pub staking_pool: Option<Arc<Mutex<StakingPool>>>,
    pub max_committee_size: Option<usize>,
    pub committed_epoch_hashes: Vec<Hash512>,
    pub committed_epoch_qc_entropy: Vec<Hash512>,
    pub pending_equivocations: Vec<(Vote, Vote)>,
    pub active_crlist: InclusionList,
    /// Vista de admisión por `tx_id` en `active_crlist` para expirar entradas obsoletas (AUD16-C01).
    pub active_crlist_views: HashMap<Hash512, u64>,
    /// Número total de shards activos en la red (`1` = modo Monolithic).
    pub active_shards: u16,
    /// Raíces `outgoing_receipts_root` verificadas y ancladas por `(source_shard, source_height)`
    /// para validar criptográficamente `incoming_receipts` en bloques multi-shard.
    pub anchored_receipts_roots: HashMap<(ShardId, BlockHeight), Hash512>,
    /// Anclajes de shards secundarios pendientes de incluir en la próxima propuesta de Shard 0 (AUD4-C05).
    pub pending_shard_anchors: Vec<ShardHeaderAnchor>,
    /// Recibos cross-shard probados pendientes de acreditar en la próxima propuesta de este shard (AUD4-C05).
    pub pending_incoming_receipts: Vec<ProvenCrossShardReceipt>,
    /// Subcomités A-Res Q60 por shard para verificar QCs de `ShardHeaderAnchor` en Shard 0 (AUD4-C05).
    pub shard_committees: BTreeMap<ShardId, ValidatorSet>,
    /// Evidencias de equivocación pendientes de shards secundarios `1..S-1` para incluir en Shard 0 (ALTA-02).
    pub pending_shard_equivocations: Vec<(ShardId, Vote, Vote)>,
    /// Semillas de época calculadas exactamente por `StakingPool` indexadas por altura de frontera (AUD16-A01).
    pub epoch_seeds_by_height: BTreeMap<BlockHeight, Hash512>,
    /// Eventos de bloques finalizados con recibos salientes y QC para orquestación multi-shard en vivo (CRIT-02).
    pub pending_finalized_shard_events: Vec<FinalizedShardBlockInfo>,
    /// Altura del último snapshot aplicado vía State Sync para evitar barridos O(H) en `ServerDaemon` (AUD7-A04).
    pub last_state_sync_height: Option<BlockHeight>,
}

/// Metadatos de un bloque recién finalizado en cualquier shard para emitir `ShardHeaderAnchor`,
/// enrutar `CrossShardReceipt` salientes y actualizar métricas de actividad en `ShardManager` (CRIT-02).
#[derive(Clone, Debug)]
pub struct FinalizedShardBlockInfo {
    pub shard_id: ShardId,
    pub height: BlockHeight,
    pub view: rots_consensus_types::ViewNumber,
    pub block_hash: Hash512,
    pub state_root: Hash512,
    pub header: rots_consensus_types::BlockHeader,
    pub outgoing_receipts: Vec<rots_consensus_types::CrossShardReceipt>,
    pub qc: QuorumCertificate,
    pub tx_weight_bytes: usize,
    pub batch_sig_proof_bytes: usize,
    pub stark_tx_count: u64,
}

impl ConsensusWorker {
    pub fn new(
        mut engine: BftEngine,
        db: Arc<Mutex<Database>>,
        utxo_set: Arc<Mutex<UtxoSet>>,
        mempool: Arc<Mutex<Mempool>>,
        total_emission_blocks: BlockHeight,
    ) -> Self {
        let last_committed_height = {
            let db_lock = lock_sync(&db);
            let meta = db_lock.load_metadata().ok().flatten();
            if let Some(m) = meta {
                let mut recent_blocks = Vec::new();
                let mut committed_hashes = Vec::new();
                if m.highest_height > BlockHeight::GENESIS {
                    if let Ok(block) = db_lock.get_block_by_height(m.highest_height) {
                        committed_hashes.push(block.header.block_hash_for_shard(engine.shard_id));
                        recent_blocks.push(block);
                    } else if let Ok(hdr) = db_lock.get_block_header_by_height(m.highest_height) {
                        committed_hashes.push(hdr.block_hash_for_shard(engine.shard_id));
                    }
                }
                // Restaurar también la cadena de bloques certificados por `highest_qc` que aún no
                // habían alcanzado finalidad 2-chain al apagarse el nodo (evita salto de altura al reiniciar).
                if !m.highest_qc.is_genesis() {
                    let mut curr_hash = m.highest_qc.block_hash;
                    let mut hops = 0usize;
                    while !curr_hash.is_zero() && hops < 16 {
                        hops += 1;
                        if recent_blocks
                            .iter()
                            .any(|b| b.header.block_hash_for_shard(engine.shard_id) == curr_hash)
                        {
                            break;
                        }
                        if let Ok(pending_block) = db_lock.get_block_by_hash(&curr_hash) {
                            let parent = pending_block.header.parent_hash;
                            let h = pending_block.header.height;
                            recent_blocks.push(pending_block);
                            if h <= m.highest_height {
                                break;
                            }
                            curr_hash = parent;
                        } else {
                            break;
                        }
                    }
                }
                engine.restore_state(m.highest_qc.clone(), recent_blocks, committed_hashes);
                let mut highest_known_view = m
                    .highest_view
                    .max(m.highest_qc.view)
                    .max(engine.safety.locked_qc.view);
                if let Some(last_voted) = engine.safety.last_voted_view {
                    highest_known_view = highest_known_view.max(last_voted);
                }
                if highest_known_view >= engine.pacemaker.current_view() {
                    engine.pacemaker.advance_to(highest_known_view.next());
                }
                m.highest_height
            } else {
                if let Some(last_voted) = engine.safety.last_voted_view {
                    engine.pacemaker.advance_to(last_voted.next());
                }
                BlockHeight::GENESIS
            }
        };

        let (restored_epoch_hashes, restored_epoch_qc_entropy) =
            if last_committed_height > BlockHeight::GENESIS {
                match lock_sync(&db).load_epoch_entropy_snapshot() {
                    Ok(Some((snap_h, snap_hashes, snap_qc))) if snap_h == last_committed_height => {
                        (snap_hashes, snap_qc)
                    }
                    Ok(_) => (Vec::new(), Vec::new()),
                    Err(e) => {
                        eprintln!(
                            "[ConsensusWorker] Error cargando instantánea de entropía de época en altura #{}: {}",
                            last_committed_height, e
                        );
                        (Vec::new(), Vec::new())
                    }
                }
            } else {
                (Vec::new(), Vec::new())
            };

        Self {
            engine,
            db,
            utxo_set,
            mempool,
            total_emission_blocks,
            last_committed_height,
            account_state: None,
            pruning_policy: None,
            staking_pool: None,
            max_committee_size: None,
            committed_epoch_hashes: restored_epoch_hashes,
            committed_epoch_qc_entropy: restored_epoch_qc_entropy,
            pending_equivocations: Vec::new(),
            active_crlist: InclusionList::default(),
            active_crlist_views: HashMap::new(),
            active_shards: 1,
            anchored_receipts_roots: HashMap::new(),
            pending_shard_anchors: Vec::new(),
            pending_incoming_receipts: Vec::new(),
            shard_committees: BTreeMap::new(),
            pending_shard_equivocations: Vec::new(),
            epoch_seeds_by_height: BTreeMap::new(),
            pending_finalized_shard_events: Vec::new(),
            last_state_sync_height: None,
        }
    }

    /// Drena los eventos de bloques finalizados para que `ShardManager` emita `ShardHeaderAnchor`
    /// y enrute `CrossShardReceipt` salientes hacia los shards destino (CRIT-02).
    pub fn drain_finalized_shard_events(&mut self) -> Vec<FinalizedShardBlockInfo> {
        std::mem::take(&mut self.pending_finalized_shard_events)
    }

    /// Drena las equivocaciones detectadas en este shard secundario (`1..S-1`) etiquetadas con `shard_id`
    /// para su inclusión y slashing económico en Shard 0 (CRIT-03).
    pub fn drain_equivocations_for_beacon(&mut self) -> Vec<(ShardId, Vote, Vote)> {
        if self.engine.shard_id.is_beacon() {
            return Vec::new();
        }
        let sid = self.engine.shard_id;
        std::mem::take(&mut self.pending_equivocations)
            .into_iter()
            .map(|(v1, v2)| (sid, v1, v2))
            .collect()
    }

    /// Valida estructural y criptográficamente todos los `ShardHeaderAnchor` incluidos en `block` (AUD4-C05).
    pub fn validate_block_shard_anchors(&self, block: &Block) -> Result<(), String> {
        if block.shard_anchors.is_empty() {
            return Ok(());
        }
        if !self.engine.shard_id.is_beacon() {
            return Err(format!(
                "ShardHeaderAnchor prohibido en bloques de {} (solo permitido en Shard 0)",
                self.engine.shard_id
            ));
        }
        for anchor in &block.shard_anchors {
            if anchor.shard_id.is_beacon() {
                return Err("ShardHeaderAnchor no puede referenciar a Shard 0".into());
            }
            if anchor.shard_id.as_u16() >= self.active_shards {
                return Err(format!(
                    "ShardHeaderAnchor referencia shard {} fuera de active_shards={}",
                    anchor.shard_id, self.active_shards
                ));
            }
            if anchor.qc.is_genesis()
                || anchor.qc.height != anchor.height
                || anchor.qc.view != anchor.view
            {
                return Err(format!(
                    "ShardHeaderAnchor de ({}, h={}) posee QC inválido o inconsistente",
                    anchor.shard_id, anchor.height
                ));
            }
            // C-08: Exigir subcomité conocido y verificación criptográfica obligatoria (nunca omitir silenciosamente)
            let committee = self.shard_committees.get(&anchor.shard_id).ok_or_else(|| {
                format!(
                    "Subcomité desconocido para ShardHeaderAnchor de {}; verificación obligatoria rechazada",
                    anchor.shard_id
                )
            })?;
            anchor.verify(committee).map_err(|e| {
                format!(
                    "Verificación criptográfica de ShardHeaderAnchor ({}, h={}) falló: {}",
                    anchor.shard_id, anchor.height, e
                )
            })?;
        }
        Ok(())
    }

    /// Configura el pool de staking dinámico para la rotación de comités por época.
    pub fn set_staking_pool(&mut self, pool: Arc<Mutex<StakingPool>>) {
        self.staking_pool = Some(pool);
    }

    /// Configura el límite máximo de validadores para crecimiento dinámico del comité BFT.
    pub fn set_max_committee_size(&mut self, max_size: usize) {
        self.max_committee_size = Some(max_size);
    }

    /// Configura el estado consolidado de cuentas en memoria.
    pub fn set_account_state(&mut self, state: Arc<Mutex<AccountLedgerState>>) {
        self.account_state = Some(state);
    }

    /// Configura la política de poda de historial en disco (ej. 31 días / 669.600 bloques de 4s).
    pub fn set_pruning_policy(&mut self, policy: PruningPolicy) {
        self.pruning_policy = Some(policy);
    }

    /// M-04 / AUD16-A02: En modo multi-shard (`active_shards > 1`), exige que los nuevos depósitos a
    /// `staking_reserve_address()` provengan de Shard 0, mientras que permite `staking_unbond_address()`
    /// desde shards secundarios cuando el remitente es candidato registrado o posee delegaciones activas.
    fn validate_tx_staking_shard_routing(
        tx: &Transaction,
        active_shards: u16,
        pool_opt: Option<&StakingPool>,
    ) -> Result<(), String> {
        if active_shards <= 1 {
            return Ok(());
        }
        let reserve_addr = rots_staking::staking_reserve_address();
        let unbond_addr = rots_staking::staking_unbond_address();
        let touches_reserve = tx
            .outputs
            .iter()
            .any(|out| out.recipient_pubkey_hash == reserve_addr);
        let touches_unbond = tx
            .outputs
            .iter()
            .any(|out| out.recipient_pubkey_hash == unbond_addr);
        if touches_reserve || touches_unbond {
            let first_in = tx
                .inputs
                .first()
                .filter(|i| !i.public_key.is_empty())
                .ok_or_else(|| {
                    "Operación de staking en modo multi-shard sin entrada/clave pública rechazada"
                        .to_string()
                })?;
            let sender_addr = rots_crypto_hash::hash512(&first_in.public_key);
            if !rots_utxo::shard_of_address(&sender_addr, active_shards).is_beacon() {
                if touches_reserve {
                    return Err(
                        "Operaciones de staking en modo multi-shard solo se permiten desde direcciones de Shard 0"
                            .into(),
                    );
                }
                if pool_opt.is_none() {
                    // AUD17-C02: En un shard secundario (sin StakingPool local), permitir la TX de
                    // unbonding pagando el fee en su shard; la validación normal de inputs exige que
                    // la clave pública pertenezca al shard actual, y el bloque emitirá un
                    // `CrossShardReceipt::new_unbond_request` hacia Shard 0 (Beacon).
                    return Ok(());
                }
                let allowed_unbond = pool_opt.is_some_and(|pool| {
                    pool.get_candidate(&sender_addr).is_some()
                        || pool
                            .all_delegations()
                            .iter()
                            .any(|d| d.delegator == sender_addr && !d.amount.is_zero())
                });
                if !allowed_unbond {
                    return Err(
                        "Operación de unbonding en modo multi-shard rechazada: la dirección no es candidato registrado ni tiene delegaciones activas"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }

    /// AUD17-C02: Recolecta recibos `is_unbond_request` emitidos por TXs regulares en shards secundarios.
    fn collect_unbond_request_receipts(
        txs: &[Transaction],
        shard_id: rots_consensus_types::ShardId,
        block_height: BlockHeight,
        active_shards: u16,
    ) -> Vec<rots_consensus_types::CrossShardReceipt> {
        if active_shards <= 1 || shard_id.is_beacon() {
            return Vec::new();
        }
        let unbond_addr = rots_staking::staking_unbond_address();
        let mut out_reqs = Vec::new();
        for tx in txs {
            let touches_unbond = tx
                .outputs
                .iter()
                .any(|out| out.recipient_pubkey_hash == unbond_addr && !out.is_confidential());
            if !touches_unbond {
                continue;
            }
            if let Some(first_in) = tx.inputs.first().filter(|i| !i.public_key.is_empty()) {
                let sender_id = rots_crypto_hash::hash512(&first_in.public_key);
                out_reqs.push(rots_consensus_types::CrossShardReceipt::new_unbond_request(
                    shard_id,
                    block_height,
                    tx.tx_id(),
                    sender_id,
                ));
            }
        }
        out_reqs
    }

    /// AUD17-C02: Inserta recibos `is_unbond_request` justo después de los recibos de TXs regulares
    /// y antes del primer recibo de coinbase para preservar paridad 1:1 en `outgoing_receipts_root`.
    fn insert_unbond_request_receipts(
        receipts: &mut Vec<rots_consensus_types::CrossShardReceipt>,
        unbond_reqs: Vec<rots_consensus_types::CrossShardReceipt>,
    ) {
        if unbond_reqs.is_empty() {
            return;
        }
        let insert_pos = receipts
            .iter()
            .position(|r| r.is_coinbase)
            .unwrap_or(receipts.len());
        receipts.splice(insert_pos..insert_pos, unbond_reqs);
    }

    /// Valida que toda transacción con depósito a `staking_reserve_address()` cumpla las reglas
    /// de `StakingPool` ANTES de ser aceptada en mempool o bloque (cierra C-STK-02: evita quemar fondos).
    fn validate_tx_staking_rules(
        tx: &Transaction,
        pool: &StakingPool,
    ) -> Result<(), String> {
        let reserve_addr = rots_staking::staking_reserve_address();
        for out in &tx.outputs {
            if out.recipient_pubkey_hash == reserve_addr {
                if out.is_confidential() || out.amount.is_zero() {
                    return Err("Depósito de staking confidencial o con monto cero rechazado".into());
                }
                let first_in = tx
                    .inputs
                    .first()
                    .ok_or_else(|| "Depósito de staking sin entrada".to_string())?;
                pool.validate_stake_deposit(&first_in.public_key, out.amount)
                    .map_err(|e| format!("Depósito de staking inválido: {e}"))?;
            }
        }
        Ok(())
    }

    /// Verifica una evidencia de equivocación local contra el comité activo o, tras rotación
    /// de época (`AUD14-M01`), contra un candidato elegible (`status != Slashed && bonded_amount > 0`).
    fn verify_local_equivocation(
        v1: &Vote,
        v2: &Vote,
        pool: &StakingPool,
    ) -> Result<EquivocationProof, String> {
        if let Ok(proof) = EquivocationProof::new(v1.clone(), v2.clone(), pool.active_committee()) {
            return Ok(proof);
        }
        let candidate = pool
            .get_candidate(&v1.voter)
            .filter(|c| c.status != rots_staking::StakeStatus::Slashed && !c.bonded_amount.is_zero())
            .ok_or_else(|| {
                format!(
                    "Evidencia de equivocación inválida: {} no está en comité activo ni es candidato elegible",
                    v1.voter
                )
            })?;
        EquivocationProof::new_for_candidate_on_shard(
            v1.clone(),
            v2.clone(),
            candidate,
            ShardId::BEACON,
        )
        .map_err(|e| format!("Evidencia de equivocación on-chain inválida: {e}"))
    }

    /// Ejecuta de forma 100% pura y determinista la transición completa de un bloque sobre
    /// `(utxo_set, staking_pool, account_state)`:
    /// 1. Verifica y aplica evidencias de equivocación on-chain (`block.equivocations`) -> slashing determinista (C-BFT-02).
    /// 2. Extrae cuota reciclada de fondos confiscados respaldados (`recycled_portion`) (C-STK-01).
    /// 3. Valida depósitos de staking antes de aplicar TXs para impedir quema de depósitos inválidos (C-STK-02).
    /// 4. Aplica `BlockApplicator::apply_block_with_recycling(...)`.
    /// 5. Aplica depósitos, señales de unbonding y libera unbondings maduros DENTRO de la transición antes de calcular `state_root` (C-BFT-04).
    /// 6. Consolida `AccountLedgerState` y calcula el `state_root` global unificado (C-UTXO-03).
    ///
    /// Retorna `(global_state_root, recycled_portion, new_committee_opt, staking_mutated, unbonding_released, outgoing_receipts)`.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn execute_block_transition(
        utxo_set: &mut UtxoSet,
        mut staking_opt: Option<&mut StakingPool>,
        mut account_opt: Option<&mut AccountLedgerState>,
        block: &Block,
        total_emission_blocks: BlockHeight,
        epoch_hashes_for_beacon: &[Hash512],
        epoch_qc_entropy: &[Hash512],
        max_committee_size: Option<usize>,
        shard_id: ShardId,
        active_shards: u16,
        shard_committees: &BTreeMap<ShardId, ValidatorSet>,
        anchored_roots: &HashMap<(ShardId, BlockHeight), Hash512>,
    ) -> Result<
        (
            Hash512,
            Amount,
            Option<rots_consensus_types::ValidatorSet>,
            bool,
            bool,
            Vec<rots_consensus_types::CrossShardReceipt>,
        ),
        String,
    > {
        let mut new_committee_opt = None;
        let mut staking_mutated = false;
        let mut unbonding_released = false;

        // 1. Procesar evidencias de equivocación on-chain (C-BFT-02) y extraer cuota reciclada (C-STK-01)
        let recycled_portion = if let Some(ref mut pool) = staking_opt {
            for (v1, v2) in &block.equivocations {
                let proof = Self::verify_local_equivocation(v1, v2, pool)?;
                pool.slash_equivocation(&proof)
                    .map_err(|e| format!("Fallo aplicando slashing on-chain: {e}"))?;
                new_committee_opt = Some(pool.active_committee().clone());
                staking_mutated = true;
            }
            // ALTA-02: Verificar y aplicar evidencias de equivocación de shards secundarios `1..S-1`
            for (sid, v1, v2) in &block.shard_equivocations {
                let candidate = pool
                    .get_candidate(&v1.voter)
                    .ok_or_else(|| format!("Candidato infractor {} no existe en StakingPool", v1.voter))?;
                let proof = EquivocationProof::new_for_candidate_on_shard(
                    v1.clone(),
                    v2.clone(),
                    candidate,
                    *sid,
                )
                .map_err(|e| format!("Evidencia de equivocación multi-shard ({sid}) inválida: {e}"))?;
                pool.slash_equivocation(&proof)
                    .map_err(|e| format!("Fallo aplicando slashing multi-shard ({sid}): {e}"))?;
                new_committee_opt = Some(pool.active_committee().clone());
                staking_mutated = true;
            }
            // Validar depósitos de staking ANTES de aplicar TXs (cierra quema en C-STK-02)
            for tx in block.regular_transactions() {
                Self::validate_tx_staking_rules(tx, pool)?;
            }
            let recycled = pool.take_slashed_for_recycling();
            if !recycled.is_zero() {
                staking_mutated = true;
            }
            recycled
        } else {
            if !block.equivocations.is_empty() || !block.shard_equivocations.is_empty() {
                return Err("Bloque contiene evidencias de equivocación sin StakingPool activo".into());
            }
            Amount::ZERO
        };

        // 2. Aplicar atómicamente todas las TXs + Coinbase (con soporte multi-shard y verificación de recibos)
        for tx in block.regular_transactions() {
            Self::validate_tx_staking_shard_routing(tx, active_shards, staking_opt.as_deref())?;
        }

        let mut outgoing_receipts = if active_shards > 1 || !block.incoming_receipts.is_empty() {
            BlockApplicator::apply_block_for_shard(
                utxo_set,
                block.coinbase(),
                block.regular_transactions(),
                &block.incoming_receipts,
                block.header.height,
                total_emission_blocks,
                recycled_portion,
                block.batch_sig_proof.as_ref(),
                shard_id,
                active_shards,
                anchored_roots,
            )
            .map_err(|e| {
                format!(
                    "Transición de estado multi-shard inválida para bloque {}: {}",
                    block.header.height, e
                )
            })?
            .1
        } else {
            BlockApplicator::apply_block_full(
                utxo_set,
                block.coinbase(),
                block.regular_transactions(),
                block.header.height,
                total_emission_blocks,
                recycled_portion,
                block.batch_sig_proof.as_ref(),
            )
            .map_err(|e| {
                format!(
                    "Transición de estado inválida para bloque {}: {}",
                    block.header.height, e
                )
            })?;
            Vec::new()
        };

        let unbond_reqs = Self::collect_unbond_request_receipts(
            block.regular_transactions(),
            shard_id,
            block.header.height,
            active_shards,
        );
        Self::insert_unbond_request_receipts(&mut outgoing_receipts, unbond_reqs);

        // 3. Procesar mutaciones de staking + unbondings maduros ANTES de calcular state_root (C-BFT-04)
        let (staking_root, entropy_root) = if let Some(ref mut pool) = staking_opt {
            // AUD17-C02 / AUD18-M01: Procesar solicitudes de unbonding cross-shard recibidas desde shards secundarios.
            if shard_id.is_beacon() {
                for proven in &block.incoming_receipts {
                    if proven.receipt.is_unbond_request
                        && apply_unbond_for_address(
                            pool,
                            &proven.receipt.recipient,
                            block.header.height.as_u64(),
                        )
                    {
                        staking_mutated = true;
                    }
                }
            }
            let reserve_addr = rots_staking::staking_reserve_address();
            let unbond_addr = rots_staking::staking_unbond_address();
            for tx in block.regular_transactions() {
                for out in &tx.outputs {
                    if out.recipient_pubkey_hash == reserve_addr
                        && !out.is_confidential()
                        && !out.amount.is_zero()
                    {
                        if let Some(first_in) = tx.inputs.first() {
                            if !first_in.public_key.is_empty() {
                                pool.process_stake_deposit(
                                    first_in.public_key.clone(),
                                    out.amount,
                                    block.header.height.as_u64(),
                                )
                                .map_err(|e| {
                                    format!(
                                        "Fallo al aplicar depósito de staking en bloque #{}: {e}",
                                        block.header.height
                                    )
                                })?;
                                staking_mutated = true;
                            }
                        }
                    } else if out.recipient_pubkey_hash == unbond_addr && !out.is_confidential() {
                        if let Some(first_in) = tx.inputs.first() {
                            if !first_in.public_key.is_empty() {
                                let val_id = rots_crypto_hash::hash512(&first_in.public_key);
                                if apply_unbond_for_address(pool, &val_id, block.header.height.as_u64()) {
                                    staking_mutated = true;
                                }
                            }
                        }
                    }
                }
            }

            let mut all_released = pool.process_mature_unbondings(block.header.height.as_u64());
            let mut released_deleg =
                pool.process_mature_delegation_unbondings(block.header.height.as_u64());
            all_released.append(&mut released_deleg);

            if !all_released.is_empty() {
                staking_mutated = true;
                unbonding_released = true;
                // Clave determinista basada únicamente en (height, idx) para que coincida antes y después de firmar header
                let release_tx_id = hash512_with_domain(
                    b"ROTS-UNBONDING-RELEASE-TXID-V1",
                    &block.header.height.as_u64().to_le_bytes(),
                );
                for (idx, (val_id, amt)) in all_released.into_iter().enumerate() {
                    if amt.is_zero() {
                        continue;
                    }
                    if active_shards > 1 {
                        let dest_shard = rots_utxo::shard_of_address(&val_id, active_shards);
                        if dest_shard != shard_id {
                            outgoing_receipts.push(rots_consensus_types::CrossShardReceipt {
                                source_shard: shard_id,
                                dest_shard,
                                source_height: block.header.height,
                                source_tx_id: release_tx_id,
                                output_index: (10_000 + idx) as u32,
                                recipient: val_id,
                                amount: amt,
                                is_coinbase: false,
                                is_unbond_request: false,
                            });
                            continue;
                        }
                    }
                    let outpoint = rots_tx::OutPoint::new(release_tx_id, (10_000 + idx) as u32);
                    let entry = rots_utxo::UtxoEntry::new_regular(
                        rots_tx::TxOutput::new(amt, val_id),
                        block.header.height,
                    );
                    utxo_set.insert(outpoint, entry);
                    if idx <= u8::MAX as usize {
                        utxo_set.account_index_mut().register_address(val_id);
                        utxo_set.account_index_mut().register_utxo(
                            rots_tx::CompactInputRef::new_in_shard(
                                shard_id.as_u16() as u8,
                                block.header.height.as_u64() as u32,
                                rots_utxo::INCOMING_RECEIPT_TX_IDX - 1,
                                idx as u8,
                            ),
                            outpoint,
                        );
                    }
                }
            }

            // Transición determinista de época si cruzamos frontera
            if pool.schedule().is_epoch_boundary(block.header.height)
                && !epoch_hashes_for_beacon.is_empty()
            {
                let target_committee_size = if let Some(max_size) = max_committee_size {
                    let eligible_count = pool
                        .all_candidates()
                        .iter()
                        .filter(|c| c.is_eligible())
                        .count();
                    eligible_count.clamp(pool.active_committee().len(), max_size)
                } else {
                    pool.active_committee().len()
                };
                if let Ok(Some(elected)) = pool.try_epoch_transition_with_entropy(
                    block.header.height,
                    epoch_hashes_for_beacon,
                    epoch_qc_entropy,
                    target_committee_size,
                ) {
                    new_committee_opt = Some(elected.clone());
                    staking_mutated = true;
                }
            }

            let entropy_root = if pool.schedule().is_epoch_boundary(block.header.height) {
                Hash512::ZERO
            } else {
                compute_epoch_entropy_root(epoch_hashes_for_beacon, epoch_qc_entropy)
            };

            (Some(pool.state_root()), Some(entropy_root))
        } else {
            (None, None)
        };

        // Validar `outgoing_receipts_root` DESPUÉS de incluir recibos de coinbase y unbondings (AUD16-C01 / AUD16-A02)
        let expected_out_root = if outgoing_receipts.is_empty() {
            Hash512::ZERO
        } else {
            rots_consensus_types::CrossShardReceipt::prove_receipts_batch(&outgoing_receipts)
                .map(|(r, _)| r)
                .map_err(|e| format!("Error calculando outgoing_receipts_root: {e}"))?
        };
        if block.header.outgoing_receipts_root != expected_out_root {
            return Err(format!(
                "Discrepancia de outgoing_receipts_root en bloque #{}: esperado {}, recibido {}",
                block.header.height, expected_out_root, block.header.outgoing_receipts_root
            ));
        }

        // 4. Consolidar AccountLedgerState y obtener su raíz (C-UTXO-03)
        let account_root = if let Some(ref mut acc_state) = account_opt {
            acc_state.consolidate_from_utxo_set(utxo_set, block.header.height);
            Some(acc_state.compute_state_root())
        } else {
            None
        };

        let base_global_root = compute_global_state_root_with_entropy(
            utxo_set.state_root(),
            staking_root,
            account_root,
            entropy_root,
        );
        let shard_meta_root = compute_post_block_shard_meta_commitment(
            shard_id,
            active_shards,
            shard_committees,
            anchored_roots,
            block.header.height,
            block.header.outgoing_receipts_root,
            &block.shard_anchors,
        );
        let global_root = apply_shard_meta_commitment(base_global_root, shard_meta_root);
        Ok((
            global_root,
            recycled_portion,
            new_committee_opt,
            staking_mutated,
            unbonding_released,
            outgoing_receipts,
        ))
    }

    /// Versión sin clonación de `execute_block_transition` operando directamente sobre `UtxoOverlay`.
    #[allow(clippy::too_many_arguments)]
    fn execute_block_transition_overlay(
        utxo_overlay: &mut UtxoOverlay<'_>,
        mut staking_opt: Option<&mut StakingPool>,
        mut account_opt: Option<&mut AccountLedgerState>,
        block: &Block,
        total_emission_blocks: BlockHeight,
        epoch_hashes_for_beacon: &[Hash512],
        epoch_qc_entropy: &[Hash512],
        max_committee_size: Option<usize>,
        shard_id: ShardId,
        active_shards: u16,
        shard_committees: &BTreeMap<ShardId, ValidatorSet>,
        anchored_roots: &HashMap<(ShardId, BlockHeight), Hash512>,
    ) -> Result<(Hash512, Amount, Option<rots_consensus_types::ValidatorSet>, bool, bool), String> {
        let mut new_committee_opt = None;
        let mut staking_mutated = false;
        let mut unbonding_released = false;

        let recycled_portion = if let Some(ref mut pool) = staking_opt {
            for (v1, v2) in &block.equivocations {
                let proof = Self::verify_local_equivocation(v1, v2, pool)?;
                pool.slash_equivocation(&proof)
                    .map_err(|e| format!("Fallo aplicando slashing on-chain: {e}"))?;
                new_committee_opt = Some(pool.active_committee().clone());
                staking_mutated = true;
            }
            // ALTA-02: Verificar y aplicar evidencias de equivocación de shards secundarios `1..S-1`
            for (sid, v1, v2) in &block.shard_equivocations {
                let candidate = pool
                    .get_candidate(&v1.voter)
                    .ok_or_else(|| format!("Candidato infractor {} no existe en StakingPool", v1.voter))?;
                let proof = EquivocationProof::new_for_candidate_on_shard(
                    v1.clone(),
                    v2.clone(),
                    candidate,
                    *sid,
                )
                .map_err(|e| format!("Evidencia de equivocación multi-shard ({sid}) inválida: {e}"))?;
                pool.slash_equivocation(&proof)
                    .map_err(|e| format!("Fallo aplicando slashing multi-shard ({sid}): {e}"))?;
                new_committee_opt = Some(pool.active_committee().clone());
                staking_mutated = true;
            }
            for tx in block.regular_transactions() {
                Self::validate_tx_staking_rules(tx, pool)?;
            }
            let recycled = pool.take_slashed_for_recycling();
            if !recycled.is_zero() {
                staking_mutated = true;
            }
            recycled
        } else {
            if !block.equivocations.is_empty() || !block.shard_equivocations.is_empty() {
                return Err("Bloque contiene evidencias de equivocación sin StakingPool activo".into());
            }
            Amount::ZERO
        };

        for tx in block.regular_transactions() {
            Self::validate_tx_staking_shard_routing(tx, active_shards, staking_opt.as_deref())?;
        }

        let mut overlay_out_receipts = if active_shards > 1 || !block.incoming_receipts.is_empty() {
            utxo_overlay
                .apply_block_for_shard(
                    block.coinbase(),
                    block.regular_transactions(),
                    &block.incoming_receipts,
                    block.header.height,
                    total_emission_blocks,
                    recycled_portion,
                    block.batch_sig_proof.as_ref(),
                    shard_id,
                    active_shards,
                    anchored_roots,
                )
                .map_err(|e| {
                    format!(
                        "Transición de estado multi-shard inválida para bloque {}: {}",
                        block.header.height, e
                    )
                })?
                .1
        } else {
            utxo_overlay
                .apply_block_full(
                    block.coinbase(),
                    block.regular_transactions(),
                    block.header.height,
                    total_emission_blocks,
                    recycled_portion,
                    block.batch_sig_proof.as_ref(),
                )
                .map_err(|e| {
                    format!(
                        "Transición de estado inválida para bloque {}: {}",
                        block.header.height, e
                    )
                })?;
            Vec::new()
        };

        let overlay_unbond_reqs = Self::collect_unbond_request_receipts(
            block.regular_transactions(),
            shard_id,
            block.header.height,
            active_shards,
        );
        Self::insert_unbond_request_receipts(&mut overlay_out_receipts, overlay_unbond_reqs);

        let (staking_root, entropy_root) = if let Some(ref mut pool) = staking_opt {
            // AUD17-C02 / AUD18-M01: Procesar solicitudes de unbonding cross-shard recibidas desde shards secundarios.
            if shard_id.is_beacon() {
                for proven in &block.incoming_receipts {
                    if proven.receipt.is_unbond_request
                        && apply_unbond_for_address(
                            pool,
                            &proven.receipt.recipient,
                            block.header.height.as_u64(),
                        )
                    {
                        staking_mutated = true;
                    }
                }
            }
            let reserve_addr = rots_staking::staking_reserve_address();
            let unbond_addr = rots_staking::staking_unbond_address();
            for tx in block.regular_transactions() {
                for out in &tx.outputs {
                    if out.recipient_pubkey_hash == reserve_addr
                        && !out.is_confidential()
                        && !out.amount.is_zero()
                    {
                        if let Some(first_in) = tx.inputs.first() {
                            if !first_in.public_key.is_empty() {
                                pool.process_stake_deposit(
                                    first_in.public_key.clone(),
                                    out.amount,
                                    block.header.height.as_u64(),
                                )
                                .map_err(|e| {
                                    format!(
                                        "Fallo al aplicar depósito de staking en bloque #{}: {e}",
                                        block.header.height
                                    )
                                })?;
                                staking_mutated = true;
                            }
                        }
                    } else if out.recipient_pubkey_hash == unbond_addr && !out.is_confidential() {
                        if let Some(first_in) = tx.inputs.first() {
                            if !first_in.public_key.is_empty() {
                                let val_id = rots_crypto_hash::hash512(&first_in.public_key);
                                if apply_unbond_for_address(pool, &val_id, block.header.height.as_u64()) {
                                    staking_mutated = true;
                                }
                            }
                        }
                    }
                }
            }

            let mut all_released = pool.process_mature_unbondings(block.header.height.as_u64());
            let mut released_deleg =
                pool.process_mature_delegation_unbondings(block.header.height.as_u64());
            all_released.append(&mut released_deleg);

            if !all_released.is_empty() {
                staking_mutated = true;
                unbonding_released = true;
                let release_tx_id = hash512_with_domain(
                    b"ROTS-UNBONDING-RELEASE-TXID-V1",
                    &block.header.height.as_u64().to_le_bytes(),
                );
                for (idx, (val_id, amt)) in all_released.into_iter().enumerate() {
                    if amt.is_zero() {
                        continue;
                    }
                    if active_shards > 1 {
                        let dest_shard = rots_utxo::shard_of_address(&val_id, active_shards);
                        if dest_shard != shard_id {
                            overlay_out_receipts.push(rots_consensus_types::CrossShardReceipt {
                                source_shard: shard_id,
                                dest_shard,
                                source_height: block.header.height,
                                source_tx_id: release_tx_id,
                                output_index: (10_000 + idx) as u32,
                                recipient: val_id,
                                amount: amt,
                                is_coinbase: false,
                                is_unbond_request: false,
                            });
                            continue;
                        }
                    }
                    let outpoint = rots_tx::OutPoint::new(release_tx_id, (10_000 + idx) as u32);
                    let entry = rots_utxo::UtxoEntry::new_regular(
                        rots_tx::TxOutput::new(amt, val_id),
                        block.header.height,
                    );
                    utxo_overlay.insert(outpoint, entry);
                    if idx <= u8::MAX as usize {
                        utxo_overlay.account_index_mut().register_address(val_id);
                        utxo_overlay.account_index_mut().register_utxo(
                            rots_tx::CompactInputRef::new_in_shard(
                                shard_id.as_u16() as u8,
                                block.header.height.as_u64() as u32,
                                rots_utxo::INCOMING_RECEIPT_TX_IDX - 1,
                                idx as u8,
                            ),
                            outpoint,
                        );
                    }
                }
            }

            if pool.schedule().is_epoch_boundary(block.header.height)
                && !epoch_hashes_for_beacon.is_empty()
            {
                let target_committee_size = if let Some(max_size) = max_committee_size {
                    let eligible_count = pool
                        .all_candidates()
                        .iter()
                        .filter(|c| c.is_eligible())
                        .count();
                    eligible_count.clamp(pool.active_committee().len(), max_size)
                } else {
                    pool.active_committee().len()
                };
                if let Ok(Some(elected)) = pool.try_epoch_transition_with_entropy(
                    block.header.height,
                    epoch_hashes_for_beacon,
                    epoch_qc_entropy,
                    target_committee_size,
                ) {
                    new_committee_opt = Some(elected.clone());
                    staking_mutated = true;
                }
            }

            let entropy_root = if pool.schedule().is_epoch_boundary(block.header.height) {
                Hash512::ZERO
            } else {
                compute_epoch_entropy_root(epoch_hashes_for_beacon, epoch_qc_entropy)
            };

            (Some(pool.state_root()), Some(entropy_root))
        } else {
            (None, None)
        };

        // Validar `outgoing_receipts_root` DESPUÉS de incluir recibos de coinbase y unbondings (AUD16-C01 / AUD16-A02)
        let expected_out_root = if overlay_out_receipts.is_empty() {
            Hash512::ZERO
        } else {
            rots_consensus_types::CrossShardReceipt::prove_receipts_batch(&overlay_out_receipts)
                .map(|(r, _)| r)
                .map_err(|e| format!("Error calculando outgoing_receipts_root: {e}"))?
        };
        if block.header.outgoing_receipts_root != expected_out_root {
            return Err(format!(
                "Discrepancia de outgoing_receipts_root en bloque #{}: esperado {}, recibido {}",
                block.header.height, expected_out_root, block.header.outgoing_receipts_root
            ));
        }

        let account_root = if let Some(ref mut acc_state) = account_opt {
            acc_state.consolidate_from_utxo_overlay(utxo_overlay, block.header.height);
            Some(acc_state.compute_state_root())
        } else {
            None
        };

        let base_global_root = compute_global_state_root_with_entropy(
            utxo_overlay.state_root(),
            staking_root,
            account_root,
            entropy_root,
        );
        let shard_meta_root = compute_post_block_shard_meta_commitment(
            shard_id,
            active_shards,
            shard_committees,
            anchored_roots,
            block.header.height,
            block.header.outgoing_receipts_root,
            &block.shard_anchors,
        );
        let global_root = apply_shard_meta_commitment(base_global_root, shard_meta_root);
        Ok((global_root, recycled_portion, new_committee_opt, staking_mutated, unbonding_released))
    }

    /// Reconstruye el vector de hashes de época hasta `height` (excluyendo el bloque actual aún sin sellar)
    /// más la entropía de QCs acumulada, garantizando determinismo incluso tras reinicio.
    pub fn collect_epoch_entropy(&self, up_to_height: BlockHeight) -> (Vec<Hash512>, Vec<Hash512>) {
        if let Some(ref pool_arc) = self.staking_pool {
            let (is_boundary, blocks_per_epoch) = {
                let pool = lock_sync(pool_arc);
                let schedule = pool.schedule();
                (
                    schedule.is_epoch_boundary(up_to_height),
                    schedule.effective_blocks_per_epoch(),
                )
            };
            if is_boundary {
                return (Vec::new(), Vec::new());
            }
            let use_in_memory = up_to_height == self.last_committed_height;
            let hashes = if use_in_memory {
                self.committed_epoch_hashes.clone()
            } else {
                Vec::new()
            };
            if blocks_per_epoch > 0 && up_to_height.as_u64() > 0 {
                let epoch_start = ((up_to_height.as_u64().saturating_sub(1)) / blocks_per_epoch)
                    * blocks_per_epoch
                    + 1;
                let expected_len = up_to_height.as_u64() - epoch_start + 1;
                if !use_in_memory || (hashes.len() as u64) < expected_len {
                    let db = lock_sync(&self.db);
                    // AUD15-A01: Combinar instantánea persistida REE1 en `snap_h` con cabeceras
                    // `(snap_h + 1)..=up_to_height` para sobrevivir reinicios tras State Sync `RSN2`.
                    match db.load_epoch_entropy_snapshot() {
                        Ok(Some((snap_h, snap_hashes, snap_qc))) => {
                            let snap_u64 = snap_h.as_u64();
                            let snap_expected = snap_u64.saturating_sub(epoch_start) + 1;
                            if snap_u64 >= epoch_start
                                && snap_u64 <= up_to_height.as_u64()
                                && (snap_hashes.len() as u64) == snap_expected
                            {
                                let mut combined = snap_hashes;
                                let mut combined_qc = snap_qc;
                                let mut complete = true;
                                for h in (snap_u64 + 1)..=up_to_height.as_u64() {
                                    if let Ok(hdr) = db.get_block_header_by_height(BlockHeight::new(h))
                                    {
                                        combined.push(hdr.block_hash());
                                        if !hdr.justify_qc.is_genesis() {
                                            combined_qc.push(hdr.justify_qc.signatures_commitment());
                                        }
                                    } else {
                                        complete = false;
                                        break;
                                    }
                                }
                                if complete && (!use_in_memory || combined.len() > hashes.len()) {
                                    return (combined, combined_qc);
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            eprintln!(
                                "[ConsensusWorker] Error cargando instantánea de entropía de época en collect_epoch_entropy(up_to={}): {}",
                                up_to_height, e
                            );
                        }
                    }
                    let mut restored = Vec::with_capacity(expected_len as usize);
                    let mut restored_qc = Vec::with_capacity(expected_len as usize);
                    for h in epoch_start..=up_to_height.as_u64() {
                        if let Ok(hdr) = db.get_block_header_by_height(BlockHeight::new(h)) {
                            restored.push(hdr.block_hash());
                            if !hdr.justify_qc.is_genesis() {
                                restored_qc.push(hdr.justify_qc.signatures_commitment());
                            }
                        }
                    }
                    if (restored.len() as u64) < expected_len {
                        eprintln!(
                            "[ConsensusWorker] Entropía de época incompleta hasta altura #{}: reconstruidos {} de {} hashes esperados (epoch_start={})",
                            up_to_height,
                            restored.len(),
                            expected_len,
                            epoch_start
                        );
                    }
                    if !use_in_memory || restored.len() > hashes.len() {
                        return (restored, restored_qc);
                    }
                }
            }
            if use_in_memory {
                return (hashes, self.committed_epoch_qc_entropy.clone());
            }
            return (Vec::new(), Vec::new());
        }
        (
            self.committed_epoch_hashes.clone(),
            self.committed_epoch_qc_entropy.clone(),
        )
    }

    /// Inserta y valida una transacción en la mempool contra el estado UTXO y reglas de staking actuales.
    pub fn insert_mempool_tx(&mut self, tx: Transaction, now: u64) -> Result<Hash512, MempoolError> {
        if let Some(ref pool_arc) = self.staking_pool {
            let pool = lock_sync(pool_arc);
            if let Err(e) = Self::validate_tx_staking_shard_routing(&tx, self.active_shards, Some(&pool)) {
                return Err(MempoolError::UtxoValidationFailed(
                    rots_utxo::UtxoError::MonetaryError(e),
                ));
            }
            if let Err(e) = Self::validate_tx_staking_rules(&tx, &pool) {
                return Err(MempoolError::UtxoValidationFailed(
                    rots_utxo::UtxoError::MonetaryError(e),
                ));
            }
        } else if let Err(e) = Self::validate_tx_staking_shard_routing(&tx, self.active_shards, None) {
            return Err(MempoolError::UtxoValidationFailed(
                rots_utxo::UtxoError::MonetaryError(e),
            ));
        }
        let utxo = lock_sync(&self.utxo_set);
        let mut mempool = lock_sync(&self.mempool);
        mempool.insert_for_shard(
            tx,
            &utxo,
            self.last_committed_height,
            now,
            self.engine.shard_id.as_u16(),
        )
    }

    /// Inserta una transacción cifrada en la mempool a ciegas usando el reloj actual confiable
    /// y genera automáticamente nuestra cuota de descifrado si poseemos clave de umbral.
    pub fn insert_encrypted_mempool_tx_with_share(
        &mut self,
        entry: EncryptedMempoolEntry,
        now: u64,
    ) -> Result<(Hash512, Option<DecryptionShare>), MempoolError> {
        let utxo = lock_sync(&self.utxo_set);
        let mut mempool = lock_sync(&self.mempool);
        // AUD5-M03: Exigir madurez Coinbase (100 bloques) también en la mempool cifrada de producción
        let blind_id =
            mempool.insert_encrypted_at_height(entry, &utxo, self.last_committed_height, now)?;

        let mut generated_share = None;
        if self.engine.my_threshold_share.is_some() && self.engine.threshold_key_set.is_some() {
            if let Some(entry_mut) = mempool.get_encrypted_mut(&blind_id) {
                if let Ok(share) = self.engine.generate_decryption_share(entry_mut.payload.inner()) {
                    if let Some(key_set) = &self.engine.threshold_key_set {
                        if entry_mut.add_share(share.clone(), key_set).is_ok() {
                            generated_share = Some(share);
                        }
                    }
                }
            }
        }

        Ok((blind_id, generated_share))
    }

    /// Inserta una transacción cifrada en la mempool a ciegas y genera automáticamente nuestra cuota si poseemos clave de umbral.
    pub fn insert_encrypted_mempool_tx(
        &mut self,
        entry: EncryptedMempoolEntry,
    ) -> Result<Hash512, MempoolError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (blind_id, _) = self.insert_encrypted_mempool_tx_with_share(entry, now)?;
        Ok(blind_id)
    }

    /// AUD16-C01: Purga entradas obsoletas de `active_crlist` cuya vista de admisión expiró
    /// (`current_view > entry_view.saturating_add(2)`).
    pub fn prune_expired_crlist(&mut self) {
        let current_view = self.engine.pacemaker.current_view().as_u64();
        let views = &mut self.active_crlist_views;
        self.active_crlist.required_transactions.retain(|tx| {
            let tx_id = tx.tx_id();
            if let Some(&entry_view) = views.get(&tx_id) {
                if current_view > entry_view.saturating_add(2) {
                    views.remove(&tx_id);
                    return false;
                }
                true
            } else {
                true
            }
        });
    }

    /// AUD16-C01: Valida las reglas de staking de una transacción y simula sus efectos
    /// (`process_stake_deposit` / `start_unbonding`) sobre una copia de `pool` antes de aceptarla.
    fn validate_and_simulate_tx_staking(
        tx: &Transaction,
        pool: &mut StakingPool,
        next_height: u64,
    ) -> bool {
        if Self::validate_tx_staking_rules(tx, pool).is_err() {
            return false;
        }
        let reserve_addr = rots_staking::staking_reserve_address();
        let unbond_addr = rots_staking::staking_unbond_address();
        let mut tx_pool_probe = pool.clone();
        for out in &tx.outputs {
            if out.recipient_pubkey_hash == reserve_addr
                && !out.is_confidential()
                && !out.amount.is_zero()
            {
                if let Some(first_in) = tx.inputs.first() {
                    if !first_in.public_key.is_empty()
                        && tx_pool_probe
                            .process_stake_deposit(
                                first_in.public_key.clone(),
                                out.amount,
                                next_height,
                            )
                            .is_err()
                    {
                        return false;
                    }
                }
            } else if out.recipient_pubkey_hash == unbond_addr && !out.is_confidential() {
                if let Some(first_in) = tx.inputs.first() {
                    if !first_in.public_key.is_empty() {
                        let val_id = rots_crypto_hash::hash512(&first_in.public_key);
                        let _ = apply_unbond_for_address(&mut tx_pool_probe, &val_id, next_height);
                    }
                }
            }
        }
        *pool = tx_pool_probe;
        true
    }

    /// Verifica e integra una `SignedInclusionList` recibida de un validador del comité activo.
    pub fn handle_signed_crlist(&mut self, signed: &SignedInclusionList) -> Result<usize, String> {
        let val = self
            .engine
            .validator_set
            .get(&signed.validator_id)
            .ok_or_else(|| "Emisor de SignedInclusionList no pertenece al comité activo".to_string())?;
        signed
            .verify(&val.public_key)
            .map_err(|e| format!("Firma inválida en SignedInclusionList: {e}"))?;
        let current_view = self.engine.pacemaker.current_view().as_u64();
        if signed.view.saturating_add(2) < current_view {
            return Err("SignedInclusionList obsoleta para la vista actual".into());
        }
        if signed.view > current_view.saturating_add(2) {
            return Err("SignedInclusionList con vista futura excesiva".into());
        }
        // AUD16-C01: Clonar `staking_pool` y liberar su lock ANTES de adquirir `utxo_set` (sin deadlock AB-BA).
        let mut sim_pool = self.staking_pool.as_ref().map(|p| lock_sync(p).clone());
        let next_height = self
            .last_committed_height
            .next()
            .unwrap_or(self.last_committed_height)
            .as_u64();
        let utxo = lock_sync(&self.utxo_set);
        let mut added = 0usize;
        for tx in &signed.list.required_transactions {
            if self.active_crlist.required_transactions.len() >= 128 {
                break;
            }
            let tx_id = tx.tx_id();
            if self
                .active_crlist
                .required_transactions
                .iter()
                .any(|existing| existing.tx_id() == tx_id)
            {
                continue;
            }
            if Self::validate_tx_staking_shard_routing(tx, self.active_shards, sim_pool.as_ref()).is_err() {
                continue;
            }
            let utxo_ok = if self.active_shards > 1 {
                utxo.validate_transaction_for_shard(
                    tx,
                    self.last_committed_height,
                    false,
                    self.engine.shard_id,
                )
                .is_ok()
            } else {
                utxo.validate_transaction(tx, self.last_committed_height)
                    .is_ok()
            };
            if !utxo_ok {
                continue;
            }
            if let Some(ref mut pool) = sim_pool {
                if !Self::validate_and_simulate_tx_staking(tx, pool, next_height) {
                    continue;
                }
            }
            self.active_crlist.required_transactions.push(tx.clone());
            self.active_crlist_views.insert(tx_id, signed.view);
            added += 1;
        }
        Ok(added)
    }

    /// Procesa una cuota de descifrado con prueba verificable recibida de la red para una transacción cifrada en mempool.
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
            let mut mempool = lock_sync(&self.mempool);
            mempool
                .add_decryption_share(blind_id, share, &key_set)
                .map_err(|e| format!("Fallo al agregar cuota de descifrado: {}", e))?
        };

        if threshold_reached {
            let utxo = lock_sync(&self.utxo_set);
            let mut mempool = lock_sync(&self.mempool);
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

    /// Responde a un desafío de autenticación criptográfica de peer P2P firmando obligatoriamente
    /// sobre el transcript de sesión ML-KEM-1024 (`b"rots_peer_auth_v2:" || nonce || val_id || transcript`).
    pub fn respond_to_challenge(
        &self,
        nonce: &[u8],
        session_transcript: &[u8; 64],
    ) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let pk = self.engine.my_keypair.public_key().as_bytes().to_vec();
        let val_id = rots_crypto_hash::hash512(&pk).as_bytes().to_vec();
        let mut buf = Vec::with_capacity(18 + nonce.len() + val_id.len() + 64);
        buf.extend_from_slice(b"rots_peer_auth_v2:");
        buf.extend_from_slice(nonce);
        buf.extend_from_slice(&val_id);
        buf.extend_from_slice(session_transcript);
        let digest = rots_crypto_hash::hash512(&buf);
        let sig = self.engine.my_keypair.sign(digest.as_bytes()).ok()?;
        Some((sig.as_bytes().to_vec(), pk, val_id))
    }

    /// Escanea transacciones de la mempool a ciegas que ya cuentan con quórum de cuotas y las promociona a la mempool regular.
    pub fn process_ready_encrypted_transactions(&mut self, now: u64) -> Result<Vec<Hash512>, String> {
        let key_set = match &self.engine.threshold_key_set {
            Some(ks) => ks.clone(),
            None => return Ok(Vec::new()),
        };

        let ready_ids: Vec<Hash512> = {
            let mempool = lock_sync(&self.mempool);
            mempool
                .encrypted_entries()
                .filter(|e| e.has_threshold_shares(key_set.threshold))
                .map(|e| e.blind_id)
                .collect()
        };

        let mut promoted = Vec::new();
        let utxo = lock_sync(&self.utxo_set);
        let mut mempool = lock_sync(&self.mempool);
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

    /// Calcula el estado especulativo completo `(UtxoOverlay, Option<StakingPool>, Option<AccountLedgerState>)`
    /// sin clonar el `UtxoSet` base, reproduciendo todos los ancestros aún no comprometidos hasta `parent_hash`.
    fn compute_speculative_full_state<'a>(
        &self,
        base_utxo: &'a UtxoSet,
        parent_hash: &Hash512,
    ) -> Result<(UtxoOverlay<'a>, Option<StakingPool>, Option<AccountLedgerState>, Vec<Hash512>, Vec<Hash512>), String> {
        let mut utxo = UtxoOverlay::new(base_utxo);
        let mut staking = self.staking_pool.as_ref().map(|p| lock_sync(p).clone());
        let mut account = self.account_state.as_ref().map(|a| lock_sync(a).clone());
        let (mut epoch_hashes, mut epoch_qc_entropy) =
            self.collect_epoch_entropy(self.last_committed_height);

        let ancestors = self.get_uncommitted_ancestors(parent_hash);
        for ancestor in ancestors {
            if !ancestor.header.justify_qc.is_genesis() {
                epoch_qc_entropy.push(ancestor.header.justify_qc.signatures_commitment());
            }
            let (_root, _recycled, _new_comm, _stk_mut, _unb_rel) =
                Self::execute_block_transition_overlay(
                    &mut utxo,
                    staking.as_mut(),
                    account.as_mut(),
                    &ancestor,
                    self.total_emission_blocks,
                    &epoch_hashes,
                    &epoch_qc_entropy,
                    self.max_committee_size,
                    self.engine.shard_id,
                    self.active_shards,
                    &self.shard_committees,
                    &self.anchored_receipts_roots,
                )?;
            epoch_hashes.push(ancestor.block_hash());
            if staking
                .as_ref()
                .is_some_and(|p| p.schedule().is_epoch_boundary(ancestor.header.height))
            {
                epoch_hashes.clear();
                epoch_qc_entropy.clear();
            }
        }

        Ok((utxo, staking, account, epoch_hashes, epoch_qc_entropy))
    }

    /// Calcula el estado UTXO especulativo previo a la aplicación de un bloque que extiende `parent_hash`.
    pub fn compute_speculative_utxo_state(&self, parent_hash: &Hash512) -> Result<UtxoSet, String> {
        let utxo_guard = lock_sync(&self.utxo_set);
        let (overlay, _, _, _, _) = self.compute_speculative_full_state(&utxo_guard, parent_hash)?;
        Ok(overlay.to_utxo_set())
    }

    /// AUD10-M07: Purga anclajes de shard pendientes que ya no verifican contra el subcomité vigente.
    pub fn purge_invalid_pending_shard_anchors(&mut self) {
        self.pending_shard_anchors.retain(|a| {
            self.shard_committees
                .get(&a.shard_id)
                .is_some_and(|c| a.verify(c).is_ok())
        });
    }

    /// Construye una propuesta de bloque con su `state_root` global real (incluyendo evidencias de equivocación
    /// on-chain, reciclaje, depósitos/unbondings maduros y estado de cuentas), firma nuestro propio voto y
    /// persiste `record_vote_and_lock` (cierra C-BFT-01, C-BFT-02, C-BFT-04, C-UTXO-03, C-STK-01, C-STK-02).
    pub fn propose_and_vote(&mut self, timestamp: u64) -> Result<(Block, Vote), String> {
        // AUD10-M07: Filtrar anclajes de shard obsoletos antes de calcular `anchors_overhead` e `included_anchors`.
        self.purge_invalid_pending_shard_anchors();
        let parent_hash = self.engine.state.highest_qc.block_hash;
        let next_height = if let Some(parent_block) = self.engine.state.get_block(&parent_hash) {
            parent_block.header.height.next().unwrap_or(parent_block.header.height)
        } else if !self.engine.state.highest_qc.is_genesis() {
            self.engine
                .state
                .highest_qc
                .height
                .next()
                .unwrap_or(self.engine.state.highest_qc.height)
        } else {
            self.last_committed_height.next().unwrap_or(self.last_committed_height)
        };
        self.prune_expired_crlist();
        let crlist = self.active_crlist.clone();

        // Procesar y promocionar transacciones cifradas listas antes de seleccionar TXs
        let _ = self.process_ready_encrypted_transactions(timestamp);

        let (
            global_state_root,
            outgoing_receipts_root,
            coinbase,
            valid_txs,
            included_equivocations,
            included_shard_equivocations,
            included_receipts,
            invalid_local_indices,
            invalid_shard_indices,
        ) = {
            let utxo_guard = lock_sync(&self.utxo_set);
            let (mut sim_utxo, mut sim_staking, mut sim_account, epoch_hashes, mut epoch_qc_entropy) =
                self.compute_speculative_full_state(&utxo_guard, &parent_hash)?;

            if !self.engine.state.highest_qc.is_genesis() {
                epoch_qc_entropy.push(self.engine.state.highest_qc.signatures_commitment());
            }

            // 1. Filtrar evidencias de equivocación pendientes válidas (locales y multi-shard) contra el comité especulativo
            let mut included_equivocations = Vec::new();
            let mut included_shard_equivocations = Vec::new();
            let mut invalid_local_indices = Vec::new();
            let mut invalid_shard_indices = Vec::new();
            let recycled_portion = if let Some(ref mut pool) = sim_staking {
                for (idx, (v1, v2)) in self.pending_equivocations.iter().enumerate() {
                    if included_equivocations.len()
                        >= rots_consensus_types::block::MAX_BLOCK_EQUIVOCATIONS
                    {
                        break;
                    }
                    match Self::verify_local_equivocation(v1, v2, pool) {
                        Ok(proof) => {
                            if pool.slash_equivocation(&proof).is_ok() {
                                included_equivocations.push((v1.clone(), v2.clone()));
                            }
                        }
                        Err(_) => {
                            invalid_local_indices.push(idx);
                        }
                    }
                }
                for (idx, (sid, v1, v2)) in self.pending_shard_equivocations.iter().enumerate() {
                    if included_equivocations.len() + included_shard_equivocations.len()
                        >= rots_consensus_types::block::MAX_BLOCK_EQUIVOCATIONS
                    {
                        break;
                    }
                    let Some(candidate) = pool.get_candidate(&v1.voter) else {
                        invalid_shard_indices.push(idx);
                        continue;
                    };
                    if matches!(
                        candidate.status,
                        rots_staking::StakeStatus::Slashed | rots_staking::StakeStatus::Unbonded
                    ) {
                        invalid_shard_indices.push(idx);
                        continue;
                    }
                    match EquivocationProof::new_for_candidate_on_shard(
                        v1.clone(),
                        v2.clone(),
                        candidate,
                        *sid,
                    ) {
                        Ok(proof) => {
                            if pool.slash_equivocation(&proof).is_ok() {
                                included_shard_equivocations.push((*sid, v1.clone(), v2.clone()));
                            } else {
                                invalid_shard_indices.push(idx);
                            }
                        }
                        Err(_) => {
                            invalid_shard_indices.push(idx);
                        }
                    }
                }
                pool.take_slashed_for_recycling()
            } else {
                Amount::ZERO
            };

            // MED-01 / M-03: Calcular overhead no regular alineado 1:1 con `Block::total_tx_weight_bytes`
            let eq_overhead: usize = included_equivocations.iter().fold(0usize, |acc, (v1, v2)| {
                acc.saturating_add(168)
                    .saturating_add(v1.signature.len())
                    .saturating_add(v2.signature.len())
            });
            let shard_eq_overhead: usize =
                included_shard_equivocations
                    .iter()
                    .fold(0usize, |acc, (_, v1, v2)| {
                        acc.saturating_add(170)
                            .saturating_add(v1.signature.len())
                            .saturating_add(v2.signature.len())
                    });
            let anchors_overhead: usize = if self.engine.shard_id.is_beacon() {
                self.pending_shard_anchors
                    .iter()
                    .take(rots_consensus_types::MAX_SHARD_ANCHORS_PER_BLOCK)
                    .fold(0usize, |acc, a| acc.saturating_add(a.serialized_weight_bytes()))
            } else {
                0
            };
            // Pre-filtrar recibos entrantes válidos contra `anchored_receipts_roots` antes de descontar su peso (M-03)
            let eligible_receipts_overhead: usize = if self.active_shards > 1 {
                self.pending_incoming_receipts
                    .iter()
                    .take(rots_consensus_types::MAX_INCOMING_RECEIPTS_PER_BLOCK)
                    .filter(|proven| {
                        self.anchored_receipts_roots
                            .get(&(proven.receipt.source_shard, proven.receipt.source_height))
                            .map(|root| proven.verify_against_root(root))
                            .unwrap_or(false)
                    })
                    .fold(0usize, |acc, r| acc.saturating_add(r.serialized_len()))
            } else {
                0
            };
            let estimated_coinbase_bytes = CoinbaseBuilder::build(
                next_height,
                Amount::ZERO,
                self.engine.reward_address,
                b"rots_bft_block",
            )
            .map(|cb| cb.size_bytes())
            .unwrap_or(256);
            let non_regular_overhead = estimated_coinbase_bytes
                .saturating_add(eq_overhead)
                .saturating_add(shard_eq_overhead)
                .saturating_add(anchors_overhead)
                .saturating_add(eligible_receipts_overhead);
            let regular_tx_budget = MAX_BLOCK_WEIGHT_BYTES.saturating_sub(non_regular_overhead);

            let raw_txs = {
                let mempool = lock_sync(&self.mempool);
                let mut list = mempool.select_block_transactions(regular_tx_budget);
                let mut current_weight: usize = list.iter().map(|t| t.size_bytes()).sum();
                for req_tx in &crlist.required_transactions {
                    if !list.iter().any(|t| t.tx_id() == req_tx.tx_id()) {
                        let req_size = req_tx.size_bytes();
                        if current_weight.saturating_add(req_size) <= regular_tx_budget {
                            current_weight = current_weight.saturating_add(req_size);
                            list.push(req_tx.clone());
                        }
                    }
                }
                list
            };

            let mut valid_txs = Vec::with_capacity(raw_txs.len());
            let mut total_fees = Amount::ZERO;
            let mut sim_outgoing_receipts: Vec<rots_consensus_types::CrossShardReceipt> = Vec::new();
            let mut selection_staking = sim_staking.clone();
            let reserve_addr = rots_staking::staking_reserve_address();
            let unbond_addr = rots_staking::staking_unbond_address();
            for tx in raw_txs {
                if Self::validate_tx_staking_shard_routing(&tx, self.active_shards, selection_staking.as_ref()).is_err() {
                    continue;
                }
                let mut tx_pool_probe_opt = None;
                if let Some(ref pool) = selection_staking {
                    if Self::validate_tx_staking_rules(&tx, pool).is_err() {
                        continue;
                    }
                    let mut tx_pool_probe = pool.clone();
                    let mut staking_ok = true;
                    for out in &tx.outputs {
                        if out.recipient_pubkey_hash == reserve_addr
                            && !out.is_confidential()
                            && !out.amount.is_zero()
                        {
                            if let Some(first_in) = tx.inputs.first() {
                                if !first_in.public_key.is_empty()
                                    && tx_pool_probe
                                        .process_stake_deposit(
                                            first_in.public_key.clone(),
                                            out.amount,
                                            next_height.as_u64(),
                                        )
                                        .is_err()
                                {
                                    staking_ok = false;
                                    break;
                                }
                            }
                        } else if out.recipient_pubkey_hash == unbond_addr
                            && !out.is_confidential()
                        {
                            if let Some(first_in) = tx.inputs.first() {
                                if !first_in.public_key.is_empty() {
                                    let val_id = rots_crypto_hash::hash512(&first_in.public_key);
                                    let _ = apply_unbond_for_address(
                                        &mut tx_pool_probe,
                                        &val_id,
                                        next_height.as_u64(),
                                    );
                                }
                            }
                        }
                    }
                    if !staking_ok {
                        continue;
                    }
                    tx_pool_probe_opt = Some(tx_pool_probe);
                }
                if self.active_shards > 1 {
                    if let Ok((fee, mut receipts)) = sim_utxo.apply_transaction_for_shard(
                        &tx,
                        next_height,
                        false,
                        self.engine.shard_id,
                        self.active_shards,
                    ) {
                        if let Ok(new_fees) = total_fees.checked_add(fee) {
                            total_fees = new_fees;
                            sim_outgoing_receipts.append(&mut receipts);
                            if let (Some(ref mut pool), Some(next_pool)) =
                                (&mut selection_staking, tx_pool_probe_opt)
                            {
                                *pool = next_pool;
                            }
                            valid_txs.push(tx);
                        }
                    }
                } else if let Ok(fee) = sim_utxo.apply_transaction(&tx, next_height) {
                    if let Ok(new_fees) = total_fees.checked_add(fee) {
                        total_fees = new_fees;
                        if let (Some(ref mut pool), Some(next_pool)) =
                            (&mut selection_staking, tx_pool_probe_opt)
                        {
                            *pool = next_pool;
                        }
                        valid_txs.push(tx);
                    }
                }
            }
            // 3. Construir Coinbase exacta (subsidio solo en Shard 0 + reciclaje + comisiones)
            let subsidy = if self.engine.shard_id.is_beacon() {
                BlockRewardCalculator::block_reward_with_recycling(
                    next_height,
                    self.total_emission_blocks,
                    recycled_portion,
                )
                .map_err(|e| format!("Error calculando recompensa de bloque: {e}"))?
            } else {
                Amount::ZERO
            };
            let total_reward = subsidy
                .checked_add(total_fees)
                .map_err(|e| format!("Overflow sumando subsidio y comisiones: {e}"))?;
            let coinbase = CoinbaseBuilder::build(
                next_height,
                total_reward,
                self.engine.reward_address,
                b"rots_bft_block",
            )
            .map_err(|e| format!("Error construyendo coinbase: {e}"))?;
            // C-09: Seleccionar y aplicar `included_receipts` verificados sobre `sim_utxo` ANTES de calcular `state_root`
            let mut included_receipts: Vec<ProvenCrossShardReceipt> = Vec::new();
            if self.active_shards > 1 {
                for proven in self
                    .pending_incoming_receipts
                    .iter()
                    .take(rots_consensus_types::MAX_INCOMING_RECEIPTS_PER_BLOCK)
                {
                    if let Some(root) = self
                        .anchored_receipts_roots
                        .get(&(proven.receipt.source_shard, proven.receipt.source_height))
                    {
                        if proven.verify_against_root(root)
                            && sim_utxo
                                .apply_incoming_receipt(
                                    &proven.receipt,
                                    self.engine.shard_id,
                                    self.active_shards,
                                    next_height,
                                )
                                .is_ok()
                        {
                            included_receipts.push(proven.clone());
                        }
                    }
                }
                let sim_unbond_reqs = Self::collect_unbond_request_receipts(
                    &valid_txs,
                    self.engine.shard_id,
                    next_height,
                    self.active_shards,
                );
                Self::insert_unbond_request_receipts(&mut sim_outgoing_receipts, sim_unbond_reqs);
                let cb_id = coinbase.tx_id();
                for (out_idx, output) in coinbase.outputs.iter().enumerate() {
                    if output.amount.is_zero() || output.recipient_pubkey_hash.is_zero() {
                        continue;
                    }
                    let dest = rots_utxo::shard_of_address(&output.recipient_pubkey_hash, self.active_shards);
                    if dest != self.engine.shard_id {
                        sim_outgoing_receipts.push(rots_consensus_types::CrossShardReceipt {
                            source_shard: self.engine.shard_id,
                            dest_shard: dest,
                            source_height: next_height,
                            source_tx_id: cb_id,
                            output_index: out_idx as u32,
                            recipient: output.recipient_pubkey_hash,
                            amount: output.amount,
                            is_coinbase: true,
                            is_unbond_request: false,
                        });
                    } else {
                        sim_utxo.insert(
                            rots_tx::OutPoint::new(cb_id, out_idx as u32),
                            rots_utxo::UtxoEntry::new_coinbase(output.clone(), next_height),
                        );
                    }
                }
                sim_utxo.update_account_index_for_shard_block(
                    &coinbase,
                    &valid_txs,
                    &included_receipts,
                    next_height,
                    self.engine.shard_id,
                    self.active_shards,
                );
            } else {
                sim_utxo.apply_coinbase(&coinbase, next_height);
                sim_utxo.update_account_index_for_block(&coinbase, &valid_txs, next_height);
            }

            // 4. Aplicar staking + unbondings maduros + transición de época en estado simulado para obtener el state_root exacto
            let (staking_root, entropy_root) = if let Some(ref mut pool) = sim_staking {
                // AUD17-C02 / AUD18-M01: Procesar solicitudes de unbonding cross-shard recibidas desde shards secundarios.
                if self.engine.shard_id.is_beacon() {
                    for proven in &included_receipts {
                        if proven.receipt.is_unbond_request {
                            let _ = apply_unbond_for_address(
                                pool,
                                &proven.receipt.recipient,
                                next_height.as_u64(),
                            );
                        }
                    }
                }
                let reserve_addr = rots_staking::staking_reserve_address();
                let unbond_addr = rots_staking::staking_unbond_address();
                for tx in &valid_txs {
                    for out in &tx.outputs {
                        if out.recipient_pubkey_hash == reserve_addr
                            && !out.is_confidential()
                            && !out.amount.is_zero()
                        {
                            if let Some(first_in) = tx.inputs.first() {
                                if !first_in.public_key.is_empty() {
                                    pool.process_stake_deposit(
                                        first_in.public_key.clone(),
                                        out.amount,
                                        next_height.as_u64(),
                                    )
                                    .map_err(|e| {
                                        format!("Error procesando depósito de staking en propuesta: {}", e)
                                    })?;
                                }
                            }
                        } else if out.recipient_pubkey_hash == unbond_addr && !out.is_confidential() {
                            if let Some(first_in) = tx.inputs.first() {
                                if !first_in.public_key.is_empty() {
                                    let val_id = rots_crypto_hash::hash512(&first_in.public_key);
                                    let _ = apply_unbond_for_address(pool, &val_id, next_height.as_u64());
                                }
                            }
                        }
                    }
                }
                let mut all_released = pool.process_mature_unbondings(next_height.as_u64());
                let mut released_deleg =
                    pool.process_mature_delegation_unbondings(next_height.as_u64());
                all_released.append(&mut released_deleg);
                if !all_released.is_empty() {
                    let release_tx_id = hash512_with_domain(
                        b"ROTS-UNBONDING-RELEASE-TXID-V1",
                        &next_height.as_u64().to_le_bytes(),
                    );
                    for (idx, (val_id, amt)) in all_released.into_iter().enumerate() {
                        if amt.is_zero() {
                            continue;
                        }
                        if self.active_shards > 1 {
                            let dest_shard = rots_utxo::shard_of_address(&val_id, self.active_shards);
                            if dest_shard != self.engine.shard_id {
                                sim_outgoing_receipts.push(rots_consensus_types::CrossShardReceipt {
                                    source_shard: self.engine.shard_id,
                                    dest_shard,
                                    source_height: next_height,
                                    source_tx_id: release_tx_id,
                                    output_index: (10_000 + idx) as u32,
                                    recipient: val_id,
                                    amount: amt,
                                    is_coinbase: false,
                                    is_unbond_request: false,
                                });
                                continue;
                            }
                        }
                        let outpoint = rots_tx::OutPoint::new(release_tx_id, (10_000 + idx) as u32);
                        let entry = rots_utxo::UtxoEntry::new_regular(
                            rots_tx::TxOutput::new(amt, val_id),
                            next_height,
                        );
                        sim_utxo.insert(outpoint, entry);
                        if idx <= u8::MAX as usize {
                            sim_utxo.account_index_mut().register_address(val_id);
                            sim_utxo.account_index_mut().register_utxo(
                                rots_tx::CompactInputRef::new_in_shard(
                                    self.engine.shard_id.as_u16() as u8,
                                    next_height.as_u64() as u32,
                                    rots_utxo::INCOMING_RECEIPT_TX_IDX - 1,
                                    idx as u8,
                                ),
                                outpoint,
                            );
                        }
                    }
                }
                if pool.schedule().is_epoch_boundary(next_height) && !epoch_hashes.is_empty() {
                    let target_committee_size = if let Some(max_size) = self.max_committee_size {
                        let eligible_count = pool
                            .all_candidates()
                            .iter()
                            .filter(|c| c.is_eligible())
                            .count();
                        eligible_count.clamp(pool.active_committee().len(), max_size)
                    } else {
                        pool.active_committee().len()
                    };
                    let _ = pool.try_epoch_transition_with_entropy(
                        next_height,
                        &epoch_hashes,
                        &epoch_qc_entropy,
                        target_committee_size,
                    );
                }
                let entropy_root = if pool.schedule().is_epoch_boundary(next_height) {
                    Hash512::ZERO
                } else {
                    compute_epoch_entropy_root(&epoch_hashes, &epoch_qc_entropy)
                };
                (Some(pool.state_root()), Some(entropy_root))
            } else {
                (None, None)
            };

            // Calcular `outgoing_receipts_root` DESPUÉS de incluir recibos de coinbase y unbondings (AUD16-C01 / AUD16-A02)
            let outgoing_receipts_root = if sim_outgoing_receipts.is_empty() {
                Hash512::ZERO
            } else {
                rots_consensus_types::CrossShardReceipt::prove_receipts_batch(
                    &sim_outgoing_receipts,
                )
                .map(|(r, _)| r)
                .map_err(|e| format!("Error calculando outgoing_receipts_root: {e}"))?
            };

            let account_root = if let Some(ref mut acc) = sim_account {
                acc.consolidate_from_utxo_overlay(&sim_utxo, next_height);
                Some(acc.compute_state_root())
            } else {
                None
            };

            let base_global_state_root = compute_global_state_root_with_entropy(
                sim_utxo.state_root(),
                staking_root,
                account_root,
                entropy_root,
            );
            let included_anchors_for_root: Vec<ShardHeaderAnchor> =
                if self.engine.shard_id.is_beacon() {
                    self.pending_shard_anchors
                        .iter()
                        .take(rots_consensus_types::MAX_SHARD_ANCHORS_PER_BLOCK)
                        .cloned()
                        .collect()
                } else {
                    Vec::new()
                };
            let shard_meta_root = compute_post_block_shard_meta_commitment(
                self.engine.shard_id,
                self.active_shards,
                &self.shard_committees,
                &self.anchored_receipts_roots,
                next_height,
                outgoing_receipts_root,
                &included_anchors_for_root,
            );
            let global_state_root =
                apply_shard_meta_commitment(base_global_state_root, shard_meta_root);
            (
                global_state_root,
                outgoing_receipts_root,
                coinbase,
                valid_txs,
                included_equivocations,
                included_shard_equivocations,
                included_receipts,
                invalid_local_indices,
                invalid_shard_indices,
            )
        };

        // AUD14-M01: Purgar evidencias locales que ya no verifican ni contra comité activo ni candidato elegible.
        if !invalid_local_indices.is_empty() {
            for idx in invalid_local_indices.into_iter().rev() {
                if idx < self.pending_equivocations.len() {
                    self.pending_equivocations.remove(idx);
                }
            }
        }
        // AUD17-B02: Purgar evidencias multi-shard inválidas o de candidatos ya slasheados/desvinculados.
        if !invalid_shard_indices.is_empty() {
            for idx in invalid_shard_indices.into_iter().rev() {
                if idx < self.pending_shard_equivocations.len() {
                    self.pending_shard_equivocations.remove(idx);
                }
            }
        }

        // Agregar en 1 sola prueba STARK todas las firmas Poseidon2-XMSS del bloque (si existen),
        // verificando M-03: solo adoptar `batch_sig_proof` si NO incrementa el peso por encima de `MAX_BLOCK_WEIGHT_BYTES`.
        let valid_txs_weight: usize = valid_txs.iter().map(|t| t.size_bytes()).sum();
        let (final_txs, batch_sig_proof) =
            match BlockApplicator::aggregate_xmss_block_transactions_for_shard(
                valid_txs.clone(),
                self.engine.shard_id,
            ) {
                Ok((stripped, Some(proof))) => {
                    let stripped_weight: usize = stripped.iter().map(|t| t.size_bytes()).sum();
                    let proof_weight = proof.to_bytes().len();
                    if stripped_weight.saturating_add(proof_weight) <= valid_txs_weight {
                        (stripped, Some(proof))
                    } else {
                        (valid_txs, None)
                    }
                }
                Ok((stripped, None)) => (stripped, None),
                Err(_) => (valid_txs, None),
            };

        let mut all_txs = Vec::with_capacity(1 + final_txs.len());
        all_txs.push(coinbase);
        all_txs.extend(final_txs);

        let included_anchors = if self.engine.shard_id.is_beacon() {
            self.pending_shard_anchors
                .iter()
                .take(rots_consensus_types::MAX_SHARD_ANCHORS_PER_BLOCK)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        // R2-A12: Usar exactamente los `included_receipts` aplicados sobre `sim_utxo` (sin reconstrucción divergente)

        let block = self
            .engine
            .build_block_proposal_sharded_full_with_receipts_root(
                next_height,
                timestamp,
                global_state_root,
                outgoing_receipts_root,
                all_txs,
                included_equivocations,
                included_shard_equivocations,
                batch_sig_proof,
                included_anchors,
                included_receipts,
            )
            .map_err(|e| format!("Error al proponer bloque: {}", e))?;

        // Verificar reglas de seguridad SafeNode y persistir voto + locked_qc atómicamente (cierra C-BFT-01)
        self.engine
            .safety
            .check_safe_node(&block.header)
            .map_err(|e| format!("Violación de seguridad SafeNode en propuesta propia: {}", e))?;

        let block_hash = block.header.block_hash_for_shard(self.engine.shard_id);
        let digest = Vote::compute_digest_for_shard(
            &block_hash,
            block.header.view,
            block.header.height,
            self.engine.shard_id,
        );
        let signature = self
            .engine
            .my_keypair
            .sign(digest.as_bytes())
            .map_err(|e| format!("Error al firmar voto propio: {}", e))?;

        self.engine
            .safety
            .record_vote_and_lock(block.header.view, &block.header.justify_qc)
            .map_err(|e| format!("Error al persistir registro de voto y lock propio: {}", e))?;

        let my_vote = Vote {
            block_hash,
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

    /// Comprueba si este nodo es un validador activo en el conjunto de consenso.
    pub fn is_validator(&self) -> bool {
        self.engine.validator_set.contains(&self.engine.my_id)
    }

    /// Valida una propuesta de bloque en modo observador (sin firmar ni emitir voto a la red).
    pub fn handle_proposal_observer(&mut self, block: &Block) -> Result<(), String> {
        if block.header.view.as_u64() >= u64::MAX - 1 {
            return Err("Vista de propuesta cercana a u64::MAX rechazada en observador".into());
        }
        let cur_view = self.engine.pacemaker.current_view().as_u64();
        let max_future_view =
            cur_view.saturating_add(rots_consensus_bft::state::MAX_FUTURE_VIEW_WINDOW);
        if block.header.view.as_u64() > max_future_view {
            return Err(format!(
                "Vista de propuesta {} excede la ventana futura aceptada [{}..={}] en observador",
                block.header.view, cur_view, max_future_view
            ));
        }
        if block.header.view > self.engine.pacemaker.current_view()
            && block.header.justify_qc.view.next() != block.header.view
            && !self
                .engine
                .state
                .certified_timeout_views
                .contains(&block.header.view.as_u64().saturating_sub(1))
        {
            return Err(format!(
                "Salto de vista a {} sin justify_qc consecutivo ni TimeoutCertificate para vista {} en observador",
                block.header.view,
                block.header.view.as_u64().saturating_sub(1)
            ));
        }
        if block.header.justify_qc.view >= block.header.view {
            return Err(format!(
                "QC de justificación con vista {} >= vista de propuesta {}",
                block.header.justify_qc.view, block.header.view
            ));
        }

        let expected_leader = self.engine.validator_set.select_leader(block.header.view);
        if block.header.proposer != expected_leader.validator_id {
            return Err(format!(
                "Proponente inválido para vista {}: esperado {}, recibido {}",
                block.header.view, expected_leader.validator_id, block.header.proposer
            ));
        }

        block
            .header
            .verify_proposer_signature_for_shard(&expected_leader.public_key, self.engine.shard_id)
            .map_err(|e| format!("Firma de proponente inválida en observador: {}", e))?;

        if block.header.height.as_u64() >= 2 {
            if block.header.justify_qc.is_genesis() {
                return Err(format!(
                    "QC génesis no es válido para bloque de altura {}",
                    block.header.height
                ));
            }
            if block.header.parent_hash != block.header.justify_qc.block_hash {
                return Err(format!(
                    "parent_hash {} no coincide con justify_qc.block_hash {}",
                    block.header.parent_hash, block.header.justify_qc.block_hash
                ));
            }
        }
        if block.header.height.as_u64() != block.header.justify_qc.height.as_u64().saturating_add(1) {
            return Err(format!(
                "Altura no consecutiva con justify_qc: esperado {}, recibido {}",
                block.header.justify_qc.height.as_u64().saturating_add(1),
                block.header.height
            ));
        }

        self.engine
            .verify_qc_with_grace(&block.header.justify_qc)
            .map_err(|e| format!("QC de justificación inválido en observador: {}", e))?;

        if !block.verify_merkle_root() {
            return Err("Raíz de Merkle de transacciones inválida".into());
        }
        self.validate_block_shard_anchors(block)?;

        let total_weight = block.total_tx_weight_bytes();
        if total_weight > MAX_BLOCK_WEIGHT_BYTES {
            return Err(format!(
                "El bloque excede el límite de peso permitido ({} > {})",
                total_weight, MAX_BLOCK_WEIGHT_BYTES
            ));
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if block.header.timestamp > now.saturating_add(15) {
            return Err(format!(
                "Timestamp de bloque en el futuro: {} > {}",
                block.header.timestamp,
                now.saturating_add(15)
            ));
        }
        if let Some(parent) = self.engine.state.get_block(&block.header.parent_hash) {
            if block.header.height.as_u64() != parent.header.height.as_u64().saturating_add(1) {
                return Err("Altura del bloque no es consecutiva con su padre".into());
            }
            if block.header.timestamp < parent.header.timestamp {
                return Err("Timestamp del bloque es anterior al de su bloque padre".into());
            }
        }

        // 1. Validar la transición de estado global sobre ancestros y el bloque (sin clonar UtxoSet)
        {
            let utxo_guard = lock_sync(&self.utxo_set);
            let (mut spec_utxo, mut spec_staking, mut spec_account, epoch_hashes, mut epoch_qc_entropy) =
                self.compute_speculative_full_state(&utxo_guard, &block.header.parent_hash)?;
            if !block.header.justify_qc.is_genesis() {
                epoch_qc_entropy.push(block.header.justify_qc.signatures_commitment());
            }
            let (expected_state_root, _, _, _, _) = Self::execute_block_transition_overlay(
                &mut spec_utxo,
                spec_staking.as_mut(),
                spec_account.as_mut(),
                block,
                self.total_emission_blocks,
                &epoch_hashes,
                &epoch_qc_entropy,
                self.max_committee_size,
                self.engine.shard_id,
                self.active_shards,
                &self.shard_committees,
                &self.anchored_receipts_roots,
            )?;

            if block.header.state_root != expected_state_root {
                return Err(format!(
                    "Discrepancia de state_root en bloque {}: esperado {}, recibido {}",
                    block.header.height, expected_state_root, block.header.state_root
                ));
            }
        }

        // 2. Registrar el bloque en el árbol de consenso local
        self.engine
            .safety
            .update_locked_qc(&block.header.justify_qc)
            .map_err(|e| format!("Fallo al actualizar locked_qc en observador: {}", e))?;
        self.engine
            .state
            .add_block_for_shard(block.clone(), self.engine.shard_id);
        if block.header.justify_qc.view > self.engine.state.highest_qc.view {
            self.engine.state.highest_qc = block.header.justify_qc.clone();
        }
        let certified_next = block.header.justify_qc.view.next();
        if certified_next > self.engine.pacemaker.current_view() {
            self.engine.pacemaker.advance_to(certified_next);
        }
        let _ = self
            .engine
            .state
            .process_commit_at_view(&block.header.justify_qc, self.engine.pacemaker.current_view());
        self.persist_committed_blocks()?;

        Ok(())
    }

    /// Procesa una propuesta recibida de otro validador:
    /// 1. Prevalida firma del proponente, líder, QC, Merkle, crList y SafeNode ANTES de clonar UTXO (cierra DoS).
    /// 2. Valida la transición de estado global unificada (UTXO + Staking + Cuentas + unbondings).
    /// 3. Emite el voto y persiste `record_vote_and_lock`.
    pub fn handle_proposal(&mut self, block: &Block) -> Result<Vote, String> {
        self.prune_expired_crlist();
        // AUD16-C01: Filtrar crList contra reglas de staking y enrutamiento de shard sobre una copia
        // liberando `staking_pool` antes de adquirir `utxo_set` (evita Catch-22 y deadlocks AB-BA).
        let mut sim_pool = self.staking_pool.as_ref().map(|p| lock_sync(p).clone());
        let next_height = self
            .last_committed_height
            .next()
            .unwrap_or(self.last_committed_height)
            .as_u64();
        let mut crlist = self.active_crlist.clone();
        crlist.required_transactions.retain(|tx| {
            if Self::validate_tx_staking_shard_routing(tx, self.active_shards, sim_pool.as_ref()).is_err() {
                return false;
            }
            if let Some(ref mut pool) = sim_pool {
                if !Self::validate_and_simulate_tx_staking(tx, pool, next_height) {
                    return false;
                }
            }
            true
        });

        // 0. Prevalidación criptográfica y de consenso SIN clonar estado (anti-DoS), con contexto UtxoSet para crList (AUD-A02)
        {
            let utxo_guard = lock_sync(&self.utxo_set);
            self.engine
                .prevalidate_proposal_with_utxo(block, &crlist, MAX_BLOCK_WEIGHT_BYTES, Some(&utxo_guard))
                .map_err(|e| format!("Propuesta inválida: {}", e))?;
        }

        // C-08: Validar criptográficamente todos los ShardHeaderAnchor antes de simular estado o votar
        self.validate_block_shard_anchors(block)?;

        // 1. Validar la transición de estado global sobre ancestros y el bloque (sin clonar UtxoSet)
        {
            let utxo_guard = lock_sync(&self.utxo_set);
            let (mut spec_utxo, mut spec_staking, mut spec_account, epoch_hashes, mut epoch_qc_entropy) =
                self.compute_speculative_full_state(&utxo_guard, &block.header.parent_hash)?;
            if !block.header.justify_qc.is_genesis() {
                epoch_qc_entropy.push(block.header.justify_qc.signatures_commitment());
            }
            let (expected_state_root, _, _, _, _) = Self::execute_block_transition_overlay(
                &mut spec_utxo,
                spec_staking.as_mut(),
                spec_account.as_mut(),
                block,
                self.total_emission_blocks,
                &epoch_hashes,
                &epoch_qc_entropy,
                self.max_committee_size,
                self.engine.shard_id,
                self.active_shards,
                &self.shard_committees,
                &self.anchored_receipts_roots,
            )?;

            if block.header.state_root != expected_state_root {
                return Err(format!(
                    "Discrepancia de state_root en bloque {}: esperado {}, recibido {}",
                    block.header.height, expected_state_root, block.header.state_root
                ));
            }
        }

        // 2. Firmar voto y persistir record_vote_and_lock (AUD-A02: pasar UtxoSet para validación crList)
        let vote = {
            let utxo_guard = lock_sync(&self.utxo_set);
            self.engine
                .handle_proposal_with_utxo(block, &crlist, MAX_BLOCK_WEIGHT_BYTES, Some(&utxo_guard))
                .map_err(|e| format!("Propuesta inválida: {}", e))?
        };

        // 3. Aplicar finalidad justificada por header.justify_qc a disco y estado
        self.persist_committed_blocks()?;

        // 4. Registrar nuestro propio voto y procesar QC si alcanza quórum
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
    /// Ante doble voto (equivocación), encola la evidencia verificada para inclusión on-chain
    /// en lugar de mutar `ValidatorSet` localmente (cierra C-BFT-02).
    pub fn handle_vote(&mut self, vote: Vote) -> Result<Option<QuorumCertificate>, String> {
        let current_committee_root = self.engine.validator_set.merkle_root();
        let mut equivocation_prev_set: Option<rots_consensus_types::ValidatorSet> = None;
        let mut equivocation_vote1 = if let Some((prev_hash, prev_height, prev_sig)) = self
            .engine
            .state
            .voted_in_view
            .get(&(current_committee_root, vote.view, vote.voter))
        {
            if *prev_hash != vote.block_hash {
                Some(Vote {
                    block_hash: *prev_hash,
                    view: vote.view,
                    height: *prev_height,
                    voter: vote.voter,
                    signature: prev_sig.clone(),
                })
            } else {
                None
            }
        } else {
            None
        };
        if equivocation_vote1.is_none() {
            if let Some(prev_set) = self.engine.active_previous_validator_set(vote.view) {
                let prev_committee_root = prev_set.merkle_root();
                if let Some((prev_hash, prev_height, prev_sig)) = self
                    .engine
                    .state
                    .voted_in_view
                    .get(&(prev_committee_root, vote.view, vote.voter))
                {
                    if *prev_hash != vote.block_hash {
                        equivocation_vote1 = Some(Vote {
                            block_hash: *prev_hash,
                            view: vote.view,
                            height: *prev_height,
                            voter: vote.voter,
                            signature: prev_sig.clone(),
                        });
                        equivocation_prev_set = Some(prev_set.clone());
                    }
                }
            }
        }

        let result = self.engine.handle_vote(vote.clone());

        // C-BFT-02 / C-02 / AUD12-B01: NO mutar ValidatorSet localmente; encolar evidencia válida para el shard actual
        if let Some(vote1) = equivocation_vote1 {
            let val_set_ref = equivocation_prev_set
                .as_ref()
                .unwrap_or(&self.engine.validator_set);
            if EquivocationProof::new_for_shard(
                vote1.clone(),
                vote.clone(),
                val_set_ref,
                self.engine.shard_id,
            )
            .is_ok()
            {
                let already_queued = self
                    .pending_equivocations
                    .iter()
                    .any(|(a, _)| a.voter == vote.voter && a.view == vote.view);
                if !already_queued && self.pending_equivocations.len() < 128 {
                    self.pending_equivocations.push((vote1, vote.clone()));
                }
            }
        }

        let mut qc_opt = result.map_err(|e| format!("Error al procesar voto: {}", e))?;

        if let Some(ref mut qc) = qc_opt {
            // Fase 3.2: Cuando el comité supera 16 validadores, comprimir el QC a StarkQcProof
            // para propagarlo en red (GossipQc y BlockHeader) en lugar de enviar decenas de firmas PQC crudas.
            if self.engine.validator_set.validators().len() > 16 && !qc.is_stark_aggregated() {
                if let Ok(compact_qc) =
                    qc.into_stark_aggregated_for_shard(&self.engine.validator_set, self.engine.shard_id)
                {
                    if compact_qc
                        .verify_for_shard(&self.engine.validator_set, self.engine.shard_id)
                        .is_ok()
                    {
                        *qc = compact_qc;
                    }
                }
            }
            if qc.view > self.engine.state.highest_qc.view {
                self.engine.state.highest_qc = qc.clone();
            }
            self.persist_committed_blocks()?;
            {
                let db = lock_sync(&self.db);
                if let Some(certified_block) = self.engine.state.get_block(&qc.block_hash) {
                    let _ = db.put_block_by_hash_only(certified_block);
                }
                db.put_qc(qc)
                    .map_err(|e| format!("Fallo al guardar QC: {}", e))?;
            }
        }

        Ok(qc_opt)
    }

    /// Procesa un QuorumCertificate recibido vía gossip.
    /// NO fija `locked_qc` con un QC 1-chain (regla estricta HotStuff 2-chain para preservar viveza).
    pub fn handle_qc(&mut self, qc: &QuorumCertificate) -> Result<(), String> {
        if qc.is_genesis() {
            return Err("QC génesis no es aceptable vía gossip".into());
        }
        self.engine
            .verify_qc_with_grace(qc)
            .map_err(|e| format!("QC inválido recibido vía gossip: {}", e))?;

        // Solo actualizar locked_qc si el bloque certificado existe localmente y tiene un justify_qc (2-chain parent QC)
        if let Some(parent_justify) = self
            .engine
            .state
            .get_block(&qc.block_hash)
            .map(|b| b.header.justify_qc.clone())
        {
            self.engine
                .safety
                .update_locked_qc(&parent_justify)
                .map_err(|e| format!("Fallo al actualizar locked_qc 2-chain: {}", e))?;
        }

        if qc.view > self.engine.state.highest_qc.view {
            self.engine.state.highest_qc = qc.clone();
        }
        self.engine.pacemaker.advance_to(qc.view.next());
        let _ = self
            .engine
            .state
            .process_commit_at_view(qc, self.engine.pacemaker.current_view());
        self.persist_committed_blocks()?;
        {
            let db = lock_sync(&self.db);
            if let Some(certified_block) = self.engine.state.get_block(&qc.block_hash) {
                let _ = db.put_block_by_hash_only(certified_block);
            }
            db.put_qc(qc)
                .map_err(|e| format!("Fallo al guardar QC: {}", e))?;
        }
        Ok(())
    }

    /// Aplica y persiste un bloque ya certificado (tanto en commit normal como en sync histórico).
    fn commit_single_block_to_state_and_disk(
        &mut self,
        block: &Block,
        best_qc_override: Option<QuorumCertificate>,
    ) -> Result<(), String> {
        let (epoch_hashes, mut epoch_qc_entropy) =
            self.collect_epoch_entropy(self.last_committed_height);
        if !block.header.justify_qc.is_genesis() {
            epoch_qc_entropy.push(block.header.justify_qc.signatures_commitment());
        }

        self.validate_block_shard_anchors(block)?;

        // Ejecutar transición atómica sobre copias y conmutar solo si state_root coincide
        let (
            utxo_next,
            staking_next,
            account_next,
            recycled_portion,
            new_committee_opt,
            staking_mutated,
            unbonding_released,
            outgoing_receipts,
        ) = {
            let mut utxo_copy = lock_sync(&self.utxo_set).clone();
            let mut staking_copy = self.staking_pool.as_ref().map(|p| lock_sync(p).clone());
            let mut account_copy = self.account_state.as_ref().map(|a| lock_sync(a).clone());

            let (computed_root, recycled, new_comm, stk_mut, unb_rel, out_receipts) =
                Self::execute_block_transition(
                    &mut utxo_copy,
                    staking_copy.as_mut(),
                    account_copy.as_mut(),
                    block,
                    self.total_emission_blocks,
                    &epoch_hashes,
                    &epoch_qc_entropy,
                    self.max_committee_size,
                    self.engine.shard_id,
                    self.active_shards,
                    &self.shard_committees,
                    &self.anchored_receipts_roots,
                )?;

            if block.header.state_root != computed_root {
                return Err(format!(
                    "Discrepancia de state_root en bloque #{}: cabecera {}, calculado {}",
                    block.header.height, block.header.state_root, computed_root
                ));
            }

            (
                utxo_copy,
                staking_copy,
                account_copy,
                recycled,
                new_comm,
                stk_mut,
                unb_rel,
                out_receipts,
            )
        };

        // AUD10-A04: Calcular las nuevas raíces ancladas ANTES de persistir en disco para que
        // `anchored_roots.bin` quede persistido antes de `metadata` y la RAM no se modifique ante fallo de E/S.
        let has_new_roots = self.engine.shard_id.is_beacon()
            && (!block.header.outgoing_receipts_root.is_zero()
                || block
                    .shard_anchors
                    .iter()
                    .any(|a| !a.outgoing_receipts_root.is_zero()));
        let anchored_roots_next = if has_new_roots {
            let mut next_roots = self.anchored_receipts_roots.clone();
            if !block.header.outgoing_receipts_root.is_zero() {
                next_roots.insert(
                    (rots_consensus_types::ShardId::BEACON, block.header.height),
                    block.header.outgoing_receipts_root,
                );
            }
            for anchor in &block.shard_anchors {
                if !anchor.outgoing_receipts_root.is_zero() {
                    next_roots.insert(
                        (anchor.shard_id, anchor.height),
                        anchor.outgoing_receipts_root,
                    );
                }
            }
            Some(next_roots)
        } else {
            None
        };

        // AUD9-A08: Persistir bloque, snapshot/WAL, staking, cuentas, anchored_roots y metadatos en disco ANTES de mutar
        // `self.utxo_set`, `self.staking_pool`, `self.account_state`, `self.mempool` o colas en memoria.
        // Si cualquier escritura falla (`ENOSPC` / E/S), la RAM permanece íntegra en `H - 1` sin bloqueo del nodo.
        {
            let db = lock_sync(&self.db);
            db.put_block(block)
                .map_err(|e| format!("Fallo al persistir bloque finalizado: {}", e))?;

            let h_u64 = block.header.height.as_u64();
            let genesis_hash = db
                .load_metadata()
                .ok()
                .flatten()
                .map(|m| m.genesis_hash)
                .unwrap_or(Hash512::ZERO);

            let best_qc = best_qc_override.clone().unwrap_or_else(|| {
                if self.engine.state.highest_qc.view >= block.header.justify_qc.view {
                    self.engine.state.highest_qc.clone()
                } else {
                    block.header.justify_qc.clone()
                }
            });
            let block_hash_shard = block.header.block_hash_for_shard(self.engine.shard_id);
            if !best_qc.is_genesis() && best_qc.block_hash != block_hash_shard {
                if let Some(pending_high) = self.engine.state.get_block(&best_qc.block_hash) {
                    let _ = db.put_block_by_hash_only(pending_high);
                }
            }
            let meta = ChainMetadata {
                genesis_hash,
                highest_height: block.header.height,
                highest_view: block.header.view.max(best_qc.view),
                highest_qc: best_qc,
            };

            // AUD17-A01 / AUD17-A02: Usar checkpoint atómico versionado (`commit_manifest.bin`) en
            // génesis/inicio, cada 100 bloques, unbonding liberado O cualquier bloque que mute
            // `StakingPool` o `anchored_roots` para eliminar ventanas de split-brain en crash.
            let use_atomic_checkpoint = h_u64 <= 10
                || h_u64.is_multiple_of(100)
                || unbonding_released
                || staking_mutated
                || anchored_roots_next.is_some();

            if use_atomic_checkpoint {
                if let Some(ref updated_pool) = staking_next {
                    db.save_staking_pool_at_height(updated_pool, h_u64)
                        .map_err(|e| format!("Fallo al guardar StakingPool versionado en disco: {}", e))?;
                }
                if let Some(ref updated_acc) = account_next {
                    db.save_account_snapshot_at_height(updated_acc.accounts(), h_u64)
                        .map_err(|e| format!("Fallo al persistir accounts.snapshot versionado en disco: {}", e))?;
                }
                if let Some(ref next_roots) = anchored_roots_next {
                    db.save_anchored_receipts_roots_at_height(next_roots, h_u64)
                        .map_err(|e| format!("Fallo al persistir anchored_roots.bin versionado: {}", e))?;
                }
                db.save_utxo_snapshot_staged(&utxo_next, h_u64)
                    .map_err(|e| format!("Fallo al guardar instantánea UTXO staged en disco: {}", e))?;
                db.commit_atomic_checkpoint(block.header.height, Some(&meta))
                    .map_err(|e| format!("Fallo al consolidar commit_manifest.bin tras commit: {}", e))?;
            } else {
                // Bloque puro de UTXO sin mutación de staking/anchored_roots: camino rápido WAL + metadata.
                db.append_utxo_wal_with_recycling(block, recycled_portion)
                    .map_err(|e| format!("Fallo al registrar bloque en WAL UTXO: {}", e))?;
                db.save_metadata(&meta)
                    .map_err(|e| format!("Fallo al actualizar metadatos tras commit: {}", e))?;
            }

            if let Some(ref policy) = self.pruning_policy {
                if policy.should_prune(block.header.height) {
                    if let Ok(report) = db.prune_blocks(block.header.height, policy) {
                        if report.pruned_count > 0 {
                            println!(
                                "  [Poda 31 Días] Bloques anteriores a #{} podados ({} bloques liberados). Cabeceras preservadas.",
                                report.pruned_before_height.as_u64(),
                                report.pruned_count
                            );
                        }
                    }
                }
            }
        }

        // Disco persistido exitosamente: conmutar estado en memoria de forma infalible sin doble clonado
        *lock_sync(&self.utxo_set) = utxo_next;
        if let (Some(ref pool_arc), Some(updated_pool)) = (&self.staking_pool, staking_next) {
            *lock_sync(pool_arc) = updated_pool;
        }
        if let (Some(ref acc_arc), Some(updated_acc)) = (&self.account_state, account_next) {
            *lock_sync(acc_arc) = updated_acc;
        }

        if self.active_shards > 1 || !outgoing_receipts.is_empty() {
            let block_hash_shard = block.header.block_hash_for_shard(self.engine.shard_id);
            let qc_for_event = best_qc_override
                .clone()
                .filter(|q| q.block_hash == block_hash_shard)
                .or_else(|| {
                    if self.engine.state.highest_qc.block_hash == block_hash_shard {
                        Some(self.engine.state.highest_qc.clone())
                    } else {
                        self.engine
                            .state
                            .blocks
                            .values()
                            .find(|b| b.header.justify_qc.block_hash == block_hash_shard)
                            .map(|b| b.header.justify_qc.clone())
                    }
                })
                .unwrap_or_else(|| self.engine.state.highest_qc.clone());
            let tx_weight_bytes: usize = block.transactions.iter().map(|t| t.size_bytes()).sum();
            let batch_sig_proof_bytes = block
                .batch_sig_proof
                .as_ref()
                .map(|p| p.to_bytes().len())
                .unwrap_or(0);
            let stark_tx_count = block
                .regular_transactions()
                .iter()
                .filter(|t| {
                    t.is_confidential() || t.inputs.iter().any(|i| i.public_key.len() == 49)
                })
                .count() as u64;
            self.pending_finalized_shard_events
                .push(FinalizedShardBlockInfo {
                    shard_id: self.engine.shard_id,
                    height: block.header.height,
                    view: block.header.view,
                    block_hash: block_hash_shard,
                    state_root: block.header.state_root,
                    header: block.header.clone(),
                    outgoing_receipts,
                    qc: qc_for_event,
                    tx_weight_bytes,
                    batch_sig_proof_bytes,
                    stark_tx_count,
                });
        }

        // Registrar raíces `outgoing_receipts_root` ya persistidas en `anchored_roots.bin` (AUD4-C05 / AUD9-M17 / AUD10-A04)
        // y limpiar los `ShardHeaderAnchor` incluidos en este bloque.
        if self.engine.shard_id.is_beacon() {
            if let Some(next_roots) = anchored_roots_next {
                self.anchored_receipts_roots = next_roots;
            }
            if !block.shard_anchors.is_empty() {
                self.pending_shard_anchors.retain(|a| {
                    !block
                        .shard_anchors
                        .iter()
                        .any(|b| b.shard_id == a.shard_id && b.height == a.height)
                });
            }
        }
        if !block.incoming_receipts.is_empty() {
            self.pending_incoming_receipts.retain(|r| {
                let rid = r.receipt.receipt_id();
                !block
                    .incoming_receipts
                    .iter()
                    .any(|b| b.receipt.receipt_id() == rid)
            });
        }

        // Limpiar evidencias ya incluidas on-chain
        if !block.equivocations.is_empty() || !block.shard_equivocations.is_empty() {
            if !block.equivocations.is_empty() {
                self.pending_equivocations.retain(|(v1, _)| {
                    !block
                        .equivocations
                        .iter()
                        .any(|(b1, _)| b1.voter == v1.voter && b1.view == v1.view)
                });
            }
            if !block.shard_equivocations.is_empty() {
                self.pending_shard_equivocations.retain(|(sid, v1, _)| {
                    !block
                        .shard_equivocations
                        .iter()
                        .any(|(bs, b1, _)| *bs == *sid && b1.voter == v1.voter && b1.view == v1.view)
                });
            }
        }
        // CRIT-02: Registrar la semilla exacta de época usada por StakingPool para paridad 1:1 con ShardManager
        if let Some(ref pool_arc) = self.staking_pool {
            let pool = lock_sync(pool_arc);
            if pool.schedule().is_epoch_boundary(block.header.height) && !epoch_hashes.is_empty() {
                let target_epoch = pool.schedule().epoch_at_height(block.header.height);
                if let Ok(seed) = rots_staking::RandomBeacon::compute_epoch_seed_checked(
                    target_epoch,
                    &epoch_hashes,
                    &epoch_qc_entropy,
                ) {
                    self.epoch_seeds_by_height.insert(block.header.height, seed);
                    while self.epoch_seeds_by_height.len() > 64 {
                        self.epoch_seeds_by_height.pop_first();
                    }
                }
            }
        }

        // Remover transacciones minadas y conflictivas de la mempool
        {
            let mut mempool = lock_sync(&self.mempool);
            mempool.remove_mined_and_conflicting_transactions(block.regular_transactions());
        }

        // Actualizar historial de entropía y comité BFT si ocurrió rotación determinista
        self.committed_epoch_hashes.push(block.block_hash());
        if !block.header.justify_qc.is_genesis() {
            self.committed_epoch_qc_entropy
                .push(block.header.justify_qc.signatures_commitment());
        }
        if let Some(new_set) = new_committee_opt {
            let epoch_str = self
                .staking_pool
                .as_ref()
                .map(|p| format!("{}", lock_sync(p).current_epoch()))
                .unwrap_or_else(|| "actual".into());
            // C-04: En modo multi-shard (`active_shards > 1`), los subcomités por shard los asigna
            // `ShardManager::on_beacon_block_finalized`; no sobrescribir Shard 0 con el comité global.
            if self.active_shards <= 1 {
                println!(
                    "  ★ [Comité BFT] Actualizado en bloque #{} (época {}): {} validadores.",
                    block.header.height,
                    epoch_str,
                    new_set.len()
                );
                self.engine.update_validator_set(new_set);
            }
        }
        // AUD13-C01: Limpiar entropía de época SIEMPRE al cruzar frontera de época,
        // independientemente de si cambió el comité activo.
        if let Some(ref pool_arc) = self.staking_pool {
            if lock_sync(pool_arc).schedule().is_epoch_boundary(block.header.height) {
                self.committed_epoch_hashes.clear();
                self.committed_epoch_qc_entropy.clear();
                let _ = lock_sync(&self.db).clear_epoch_entropy_snapshot();
            }
        }

        self.active_crlist.required_transactions.clear();
        self.active_crlist_views.clear();
        self.last_committed_height = block.header.height;
        Ok(())
    }

    /// Persiste cualquier bloque que haya alcanzado finalidad irrevocable en disco.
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
            self.commit_single_block_to_state_and_disk(&block, None)?;

            let coinbase_reward = block
                .coinbase()
                .outputs
                .first()
                .map(|out| out.amount.to_string())
                .unwrap_or_else(|| "0".to_string());

            println!(
                "  [BFT Finalidad] Bloque #{} confirmado y sellado en disco | Hash: {} | Minado: {} ROTS",
                block.header.height,
                block.header.block_hash_for_shard(self.engine.shard_id),
                coinbase_reward
            );
        }
        Ok(())
    }

    /// Valida y aplica un bloque histórico durante Catch-Up exigiendo obligatoriamente:
    /// 1. Líder legítimo + firma `proposer_signature` verificada (cierra C-BFT-05).
    /// 2. `certifying_qc` válido que certifica al **propio bloque** (impide inyectar bloques punta arbitrarios).
    /// 3. `justify_qc` válido sobre el padre + `verify_merkle_root()` + vista < u64::MAX - 1.
    /// 4. Transición de estado global exacta y `state_root` coincidente.
    pub fn apply_historical_block_certified(
        &mut self,
        block: &Block,
        certifying_qc: &QuorumCertificate,
    ) -> Result<(), String> {
        if block.header.height <= self.last_committed_height {
            return Ok(());
        }
        if block.header.view.as_u64() >= u64::MAX - 1 {
            return Err("Vista de bloque histórico cercana a u64::MAX rechazada".into());
        }
        if !block.verify_merkle_root() {
            return Err(format!(
                "Estructura o raíz Merkle inválida en bloque histórico #{}",
                block.header.height
            ));
        }

        let expected_height = BlockHeight::from(self.last_committed_height.as_u64() + 1);
        if block.header.height != expected_height {
            return Err(format!(
                "Bloque fuera de secuencia: esperado {}, recibido {}",
                expected_height, block.header.height
            ));
        }

        // 1. Verificar líder esperado y firma del proponente (cierra C-BFT-05)
        let leader_verified = {
            let expected_leader = self.engine.validator_set.select_leader(block.header.view);
            if block.header.proposer == expected_leader.validator_id
                && block
                    .header
                    .verify_proposer_signature_for_shard(
                        &expected_leader.public_key,
                        self.engine.shard_id,
                    )
                    .is_ok()
            {
                true
            } else if let Some(prev_set) = self
                .engine
                .active_previous_validator_set(block.header.view)
            {
                let prev_leader = prev_set.select_leader(block.header.view);
                block.header.proposer == prev_leader.validator_id
                    && block
                        .header
                        .verify_proposer_signature_for_shard(
                            &prev_leader.public_key,
                            self.engine.shard_id,
                        )
                        .is_ok()
            } else {
                false
            }
        };
        if !leader_verified {
            return Err(format!(
                "Proponente o firma de proponente inválida en bloque histórico #{}",
                block.header.height
            ));
        }
        self.validate_block_shard_anchors(block)?;

        // 2. Verificar parent_hash contra cabecera previa persistida (A-03: shards secundarios pueden arrancar sin cabecera génesis en disco)
        let prev_header_res = lock_sync(&self.db).get_block_header_by_height(self.last_committed_height);
        let matches_parent = match prev_header_res {
            Ok(prev_header) => {
                let expected_parent_hash = prev_header.block_hash_for_shard(self.engine.shard_id);
                block.header.parent_hash == expected_parent_hash
                    || (self.last_committed_height == BlockHeight::GENESIS
                        && block.header.parent_hash.is_zero())
            }
            Err(e) => {
                if self.last_committed_height == BlockHeight::GENESIS
                    && !self.engine.shard_id.is_beacon()
                    && block.header.parent_hash.is_zero()
                {
                    true
                } else {
                    return Err(format!(
                        "Fallo al consultar cabecera previa en altura {}: {}",
                        self.last_committed_height, e
                    ));
                }
            }
        };
        if !matches_parent {
            return Err(format!(
                "Discrepancia en parent_hash para bloque #{}: recibido {}",
                block.header.height, block.header.parent_hash
            ));
        }

        // 3. Verificar justify_qc (sobre el padre)
        if block.header.height > BlockHeight::GENESIS {
            if block.header.justify_qc.view >= block.header.view {
                return Err(format!(
                    "QC de justificación inválido en bloque #{}: vista QC {} >= vista bloque {}",
                    block.header.height, block.header.justify_qc.view, block.header.view
                ));
            }
            if block.header.height.as_u64() >= 2 {
                if block.header.justify_qc.is_genesis() {
                    return Err(format!(
                        "QC génesis prohibido para bloque histórico #{}",
                        block.header.height
                    ));
                }
                if block.header.parent_hash != block.header.justify_qc.block_hash {
                    return Err(format!(
                        "Discrepancia entre parent_hash y justify_qc.block_hash en bloque #{}",
                        block.header.height
                    ));
                }
                if block.header.justify_qc.height.as_u64().saturating_add(1)
                    != block.header.height.as_u64()
                {
                    return Err(format!(
                        "Altura de justify_qc no consecutiva en bloque #{}",
                        block.header.height
                    ));
                }
            }
            self.engine
                .verify_qc_with_grace(&block.header.justify_qc)
                .map_err(|e| {
                    format!(
                        "QC de justificación inválido en bloque #{}: {}",
                        block.header.height, e
                    )
                })?;
        }

        // 4. Verificar que certifying_qc certifique exactamente a ESTE bloque (cierra C-BFT-05 + AUD-C01)
        let block_hash = block.header.block_hash_for_shard(self.engine.shard_id);
        if certifying_qc.is_genesis()
            || certifying_qc.block_hash != block_hash
            || certifying_qc.height != block.header.height
            || certifying_qc.view != block.header.view
        {
            return Err(format!(
                "QuorumCertificate certificador no coincide con el bloque histórico #{}",
                block.header.height
            ));
        }
        self.engine
            .verify_qc_with_grace(certifying_qc)
            .map_err(|e| {
                format!(
                    "QuorumCertificate certificador inválido para bloque histórico #{}: {}",
                    block.header.height, e
                )
            })?;

        // 5. Aplicar transición global determinista y persistir
        self.commit_single_block_to_state_and_disk(block, Some(certifying_qc.clone()))?;

        self.engine
            .state
            .add_block_for_shard(block.clone(), self.engine.shard_id);
        if self.engine.state.committed_blocks.insert(block_hash) {
            self.engine.state.committed_order.push_back(block_hash);
        }
        let _ = self.engine.safety.update_locked_qc(&block.header.justify_qc);
        if certifying_qc.view > self.engine.state.highest_qc.view {
            self.engine.state.highest_qc = certifying_qc.clone();
        }
        let target_view = block.header.view.max(certifying_qc.view);
        if target_view >= self.engine.pacemaker.current_view() {
            self.engine.pacemaker.advance_to(target_view.next());
        }

        Ok(())
    }

    /// Aplica un lote de bloques históricos verificando la cadena de QCs entre bloques consecutivos:
    /// cada `blocks[i]` queda certificado por `blocks[i + 1].header.justify_qc`, y el bloque punta
    /// `blocks[last]` NO se commitea sin QC certificador (solo se registra como propuesta observada
    /// hasta recibir su QC por consenso o el siguiente bloque hijo). Cierra C-BFT-05.
    pub fn apply_historical_batch(&mut self, blocks: &[Block]) -> Result<(usize, BlockHeight), String> {
        let mut applied = 0usize;
        let mut last_height = self.last_committed_height;

        for i in 0..blocks.len() {
            let block = &blocks[i];
            if block.header.height <= self.last_committed_height {
                continue;
            }
            if let Some(child) = blocks.get(i + 1) {
                let certifying_qc = &child.header.justify_qc;
                self.apply_historical_block_certified(block, certifying_qc)?;
                applied += 1;
                last_height = block.header.height;
            } else {
                // Bloque punta sin hijo en este lote: intentar certificarlo con un QC ya conocido en DB
                // o con `engine.state.highest_qc`; si aún no tiene QC, validarlo como propuesta observada
                // para que quede disponible en `engine.state.blocks` como padre del siguiente bloque.
                let block_hash_shard = block.header.block_hash_for_shard(self.engine.shard_id);
                let known_qc = lock_sync(&self.db)
                    .get_qc_by_view(block.header.view)
                    .ok()
                    .filter(|qc| qc.block_hash == block_hash_shard)
                    .or_else(|| {
                        if !self.engine.state.highest_qc.is_genesis()
                            && self.engine.state.highest_qc.block_hash == block_hash_shard
                        {
                            Some(self.engine.state.highest_qc.clone())
                        } else {
                            None
                        }
                    });
                if let Some(ref qc) = known_qc {
                    self.apply_historical_block_certified(block, qc)?;
                    applied += 1;
                    last_height = block.header.height;
                } else if !self.is_validator() {
                    self.handle_proposal_observer(block)?;
                }
            }
        }

        Ok((applied, last_height))
    }
}

pub type SharedConsensusWorker = Arc<Mutex<ConsensusWorker>>;
