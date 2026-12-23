//! Estado en memoria del consenso BFT, árbol de bloques y acumulador de votos.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use rots_consensus_types::{
    Block, QuorumCertificate, ShardId, TimeoutCertificate, TimeoutVote, ValidatorSet, ViewNumber,
    Vote,
};
use rots_crypto_hash::Hash512;
use rots_types::BlockHeight;

use crate::error::BftError;

/// Ventana por defecto de vistas para la poda de estado de consenso en memoria (~33 minutos a 2s/vista).
pub const DEFAULT_PRUNING_WINDOW_VIEWS: u64 = 1_000;

/// Máximo horizonte de vistas futuras aceptado para votos y timeouts (AUD9-A02 anti-OOM).
pub const MAX_FUTURE_VIEW_WINDOW: u64 = 64;

/// Cantidad máxima de bloques finalizados retenidos en memoria para la ventana de búsqueda O(1).
pub const DEFAULT_COMMITTED_BLOCKS_WINDOW: usize = 1_000;

/// Estado integral de consenso: almacenamiento de bloques, votos pendientes y bloques finalizados.
#[derive(Clone, Debug)]
pub struct ConsensusState {
    /// Bloques recibidos indexados por su Hash512.
    pub blocks: HashMap<Hash512, Block>,
    /// Acumulador de votos agrupados por `(committee_root, block_hash, view, height)` para aislar comités.
    pub votes: HashMap<(Hash512, Hash512, ViewNumber, BlockHeight), Vec<Vote>>,
    /// Conjunto de QCs ya emitidos para evitar emisiones redundantes tras superar > 2/3.
    pub emitted_qcs: HashSet<(Hash512, Hash512, ViewNumber, BlockHeight)>,
    /// Registro de votos emitidos por comité, vista y validador para detección de equivocación: `(committee_root, view, voter) -> (block_hash, height, signature)`.
    pub voted_in_view: BTreeMap<(Hash512, ViewNumber, Hash512), (Hash512, BlockHeight, Vec<u8>)>,
    /// Acumulador de votos de timeout por `(committee_root, view)` para construir TimeoutCertificate sin mezclar comités.
    pub timeout_votes: HashMap<(Hash512, ViewNumber), Vec<TimeoutVote>>,
    /// Vistas certificadas por TimeoutCertificate (habilitan view-change legítimo sin bloqueo).
    pub certified_timeout_views: HashSet<u64>,
    /// El Certificado de Quórum más alto conocido.
    pub highest_qc: QuorumCertificate,
    /// Registro canónico de bloques irrevocablemente finalizados (comprometidos) con búsqueda O(1).
    pub committed_blocks: HashSet<Hash512>,
    /// Cola ordenada para mantener la ventana deslizante FIFO de `committed_blocks`.
    pub committed_order: VecDeque<Hash512>,
    /// Ventana de vistas para la poda de bloques y votos antiguos.
    pub window_views: u64,
    /// Límite máximo de bloques finalizados en la ventana en memoria.
    pub max_committed_blocks: usize,
}

impl ConsensusState {
    /// Inicializa el estado con el QC Génesis y parámetros por defecto de poda.
    pub fn new() -> Self {
        Self::new_with_window(DEFAULT_PRUNING_WINDOW_VIEWS, DEFAULT_COMMITTED_BLOCKS_WINDOW)
    }

    /// Inicializa el estado configurando explícitamente las dimensiones de la ventana deslizante de poda.
    pub fn new_with_window(window_views: u64, max_committed_blocks: usize) -> Self {
        Self {
            blocks: HashMap::new(),
            votes: HashMap::new(),
            emitted_qcs: HashSet::new(),
            voted_in_view: BTreeMap::new(),
            timeout_votes: HashMap::new(),
            certified_timeout_views: HashSet::new(),
            highest_qc: QuorumCertificate::genesis(),
            committed_blocks: HashSet::new(),
            committed_order: VecDeque::new(),
            window_views,
            max_committed_blocks,
        }
    }

    /// Restaura el estado de consenso tras un reinicio desde discos/bloques recientes finalizados
    /// Restaura el estado del árbol de consenso (`highest_qc`, bloques recientes y commits) tras un reinicio (Shard 0).
    pub fn restore_from_committed(
        &mut self,
        highest_qc: QuorumCertificate,
        recent_blocks: Vec<Block>,
        committed_hashes: Vec<Hash512>,
    ) {
        self.restore_from_committed_for_shard(
            highest_qc,
            recent_blocks,
            committed_hashes,
            ShardId::BEACON,
        );
    }

    /// Restaura el estado del árbol de consenso indexando bloques por `block_hash_for_shard(shard_id)`.
    pub fn restore_from_committed_for_shard(
        &mut self,
        highest_qc: QuorumCertificate,
        recent_blocks: Vec<Block>,
        committed_hashes: Vec<Hash512>,
        shard_id: ShardId,
    ) {
        if highest_qc.view > self.highest_qc.view {
            self.highest_qc = highest_qc;
        }
        for block in recent_blocks {
            self.blocks
                .insert(block.header.block_hash_for_shard(shard_id), block);
        }
        for h in committed_hashes {
            if self.committed_blocks.insert(h) {
                self.committed_order.push_back(h);
            }
        }
        while self.committed_order.len() > self.max_committed_blocks {
            if let Some(oldest) = self.committed_order.pop_front() {
                self.committed_blocks.remove(&oldest);
            }
        }
    }

    /// Configura el tamaño de la ventana de vistas para la poda.
    pub fn set_window_views(&mut self, window_views: u64) {
        self.window_views = window_views;
    }

    /// Configura la capacidad máxima de la ventana de bloques comprometidos.
    pub fn set_max_committed_blocks(&mut self, max_committed_blocks: usize) {
        self.max_committed_blocks = max_committed_blocks;
    }

    /// Almacena un bloque recibido (Shard 0 / retrocompatible).
    pub fn add_block(&mut self, block: Block) {
        self.add_block_for_shard(block, ShardId::BEACON);
    }

    /// Almacena un bloque recibido indexándolo por su hash canónico de shard (`block_hash_for_shard`).
    pub fn add_block_for_shard(&mut self, block: Block, shard_id: ShardId) {
        self.blocks
            .insert(block.header.block_hash_for_shard(shard_id), block);
    }

    /// Ingesta un voto de timeout (Shard 0 / Monolithic), verifica su firma PQC y, si alcanza quórum (> 2/3),
    /// construye un TimeoutCertificate incluyendo `highest_qc` local válido.
    pub fn add_timeout_vote(
        &mut self,
        tv: TimeoutVote,
        validator_set: &ValidatorSet,
    ) -> Result<Option<TimeoutCertificate>, BftError> {
        self.add_timeout_vote_for_shard(tv, validator_set, ShardId::BEACON)
    }

    /// Ingesta un voto de timeout vinculado al dominio de `shard_id`, verifica su firma PQC y, si alcanza quórum (> 2/3),
    /// construye un TimeoutCertificate incluyendo `highest_qc` local válido.
    pub fn add_timeout_vote_for_shard(
        &mut self,
        tv: TimeoutVote,
        validator_set: &ValidatorSet,
        shard_id: ShardId,
    ) -> Result<Option<TimeoutCertificate>, BftError> {
        if tv.view.as_u64() >= u64::MAX - 1 {
            return Err(BftError::InvalidProposal(
                "Vista de TimeoutVote cercana a u64::MAX rechazada".into(),
            ));
        }
        tv.verify_for_shard(validator_set, shard_id)?;
        if self.certified_timeout_views.contains(&tv.view.as_u64()) {
            return Ok(None);
        }
        let committee_root = validator_set.merkle_root();
        let list = self.timeout_votes.entry((committee_root, tv.view)).or_default();
        if list.iter().any(|existing| existing.voter_id == tv.voter_id) {
            return Ok(None);
        }
        list.push(tv.clone());

        // C-05: Filtrar únicamente votos cuyo `high_qc_view <= local_hqc_view` para que un único
        // validador bizantino no pueda envenenar `max_high_qc_view` y causar un Liveness Halt permanente.
        let local_hqc_view = if !self.highest_qc.is_genesis() && self.highest_qc.view < tv.view {
            self.highest_qc.view
        } else {
            ViewNumber::GENESIS
        };

        let mut eligible_weight: u64 = 0;
        let mut eligible_sigs = Vec::with_capacity(list.len());
        for item in list.iter() {
            if item.high_qc_view <= local_hqc_view {
                if let Some(val) = validator_set.get(&item.voter_id) {
                    eligible_weight = eligible_weight.checked_add(val.weight).ok_or_else(|| {
                        BftError::InvalidProposal("Overflow en peso acumulado de timeout_votes".into())
                    })?;
                    eligible_sigs.push((item.voter_id, item.high_qc_view, item.signature.clone()));
                }
            }
        }
        if validator_set.has_quorum(eligible_weight) {
            let high_qc = if local_hqc_view > ViewNumber::GENESIS {
                Some(self.highest_qc.clone())
            } else {
                None
            };
            self.certified_timeout_views.insert(tv.view.as_u64());
            return Ok(Some(TimeoutCertificate {
                view: tv.view,
                signatures: eligible_sigs,
                high_qc,
            }));
        }
        Ok(None)
    }

    /// R2-M03: Detecta si existe quórum (o peso > f) de `TimeoutVote` en `view` que declaran un
    /// `high_qc_view` superior al `highest_qc` local, indicando que este nodo está rezagado y
    /// debe solicitar catch-up de QC para recuperar viveza.
    pub fn lag_high_qc_view_for_timeout(
        &self,
        view: ViewNumber,
        validator_set: &ValidatorSet,
    ) -> Option<ViewNumber> {
        let local_hqc_view = if !self.highest_qc.is_genesis() && self.highest_qc.view < view {
            self.highest_qc.view
        } else {
            ViewNumber::GENESIS
        };
        let list = self.timeout_votes.get(&(validator_set.merkle_root(), view))?;
        let mut higher_weight: u64 = 0;
        let mut max_higher = ViewNumber::GENESIS;
        for item in list {
            if item.high_qc_view > local_hqc_view && item.high_qc_view < view {
                if let Some(val) = validator_set.get(&item.voter_id) {
                    higher_weight = higher_weight.saturating_add(val.weight);
                    if item.high_qc_view > max_higher {
                        max_higher = item.high_qc_view;
                    }
                }
            }
        }
        if higher_weight > validator_set.total_weight() / 3 {
            Some(max_higher)
        } else {
            None
        }
    }

    /// Consulta un bloque por su hash.
    pub fn get_block(&self, hash: &Hash512) -> Option<&Block> {
        self.blocks.get(hash)
    }

    /// Ingesta un voto individual (Shard 0 / Monolithic), valida su autenticidad criptográfica y, si alcanza quórum por primera vez, genera un QC.
    pub fn add_vote(
        &mut self,
        vote: Vote,
        validator_set: &ValidatorSet,
    ) -> Result<Option<QuorumCertificate>, BftError> {
        self.add_vote_for_shard(vote, validator_set, rots_consensus_types::ShardId::BEACON)
    }

    /// Ingesta un voto individual verificándolo estrictamente en el dominio de `shard_id`.
    pub fn add_vote_for_shard(
        &mut self,
        vote: Vote,
        validator_set: &ValidatorSet,
        shard_id: rots_consensus_types::ShardId,
    ) -> Result<Option<QuorumCertificate>, BftError> {
        if vote.view.as_u64() >= u64::MAX - 1 {
            return Err(BftError::InvalidProposal(
                "Vista de voto cercana a u64::MAX rechazada".into(),
            ));
        }
        // 1. Verificamos la firma post-cuántica y pertenencia al comité en el dominio del shard
        vote.verify_for_shard(validator_set, shard_id)?;

        // SEC-BFT-01: Verificar coincidencia exacta de altura y vista si el bloque ya fue recibido
        if let Some(block) = self.blocks.get(&vote.block_hash) {
            if block.header.height != vote.height {
                return Err(BftError::InvalidProposal(format!(
                    "Discrepancia en altura para {}: bloque h={}, voto h={}",
                    vote.block_hash, block.header.height, vote.height
                )));
            }
            if block.header.view != vote.view {
                return Err(BftError::InvalidProposal(format!(
                    "Discrepancia en vista para {}: bloque v={}, voto v={}",
                    vote.block_hash, block.header.view, vote.view
                )));
            }
        }

        // SEC-BFT-02: Seguimiento de votos por comité, validador y vista para detección de equivocación / doble voto
        let committee_root = validator_set.merkle_root();
        if let Some((prev_hash, _prev_height, _prev_sig)) =
            self.voted_in_view.get(&(committee_root, vote.view, vote.voter))
        {
            if prev_hash != &vote.block_hash {
                return Err(BftError::DuplicateVote(vote.voter));
            }
            return Err(BftError::DuplicateVote(vote.voter));
        }

        let key = (committee_root, vote.block_hash, vote.view, vote.height);
        let votes_list = self.votes.entry(key).or_default();

        if votes_list.iter().any(|v| v.voter == vote.voter) {
            return Err(BftError::DuplicateVote(vote.voter));
        }

        self.voted_in_view.insert(
            (committee_root, vote.view, vote.voter),
            (vote.block_hash, vote.height, vote.signature.clone()),
        );

        votes_list.push(vote.clone());

        // Si ya se emitió QC para esta tupla, almacenar el voto pero no emitir duplicados
        if self.emitted_qcs.contains(&key) {
            return Ok(None);
        }

        // 3. Verificamos si la acumulación de votos supera el umbral supermayoritario (> 2/3)
        let mut accumulated_weight: u64 = 0;
        let mut signatures = Vec::with_capacity(votes_list.len());

        for v in votes_list.iter() {
            if let Some(val_info) = validator_set.get(&v.voter) {
                accumulated_weight = accumulated_weight.checked_add(val_info.weight).ok_or_else(
                    || BftError::InvalidProposal("Overflow en peso acumulado de votos".into()),
                )?;
                signatures.push((v.voter, v.signature.clone()));
            }
        }

        if validator_set.has_quorum(accumulated_weight) {
            self.emitted_qcs.insert(key);
            let qc = QuorumCertificate {
                block_hash: vote.block_hash,
                view: vote.view,
                height: vote.height,
                signatures,
            };

            if qc.view > self.highest_qc.view {
                self.highest_qc = qc.clone();
            }

            Ok(Some(qc))
        } else {
            Ok(None)
        }
    }

    /// Evalúa la regla de finalidad (2-Chain HotStuff Commit Rule).
    pub fn process_commit(&mut self, new_qc: &QuorumCertificate) -> Option<Hash512> {
        self.process_commit_at_view(new_qc, self.highest_qc.view)
    }

    /// Evalúa la regla de finalidad (2-Chain HotStuff Commit Rule) podando respecto a `max(highest_qc.view, reference_view)` (AUD11-A02).
    pub fn process_commit_at_view(
        &mut self,
        new_qc: &QuorumCertificate,
        reference_view: ViewNumber,
    ) -> Option<Hash512> {
        let block = self.blocks.get(&new_qc.block_hash)?;
        let parent_hash = block.header.parent_hash;

        if parent_hash.is_zero() || self.committed_blocks.contains(&parent_hash) {
            return None;
        }

        // AUD6-B04: Validación defensiva de coherencia de view/height entre QC y cabeceras
        if new_qc.view != block.header.view || new_qc.height != block.header.height {
            return None;
        }

        let parent_block = self.blocks.get(&parent_hash)?;

        if block.header.justify_qc.block_hash == parent_hash
            && block.header.justify_qc.view == parent_block.header.view
            && block.header.justify_qc.height == parent_block.header.height
            && block.header.view == parent_block.header.view.next()
            && parent_block.header.height.as_u64().checked_add(1) == Some(block.header.height.as_u64())
        {
            let mut to_commit = Vec::new();
            let mut curr = parent_hash;
            let mut chain_complete = true;
            while !curr.is_zero() && !self.committed_blocks.contains(&curr) {
                if let Some(b) = self.blocks.get(&curr) {
                    to_commit.push(curr);
                    curr = b.header.parent_hash;
                } else {
                    chain_complete = false;
                    break;
                }
            }

            if !chain_complete {
                return None;
            }

            to_commit.reverse();
            for h in to_commit {
                if self.committed_blocks.insert(h) {
                    self.committed_order.push_back(h);
                }
            }

            if new_qc.view > self.highest_qc.view {
                self.highest_qc = new_qc.clone();
            }

            self.prune_at_view(reference_view);
            Some(parent_hash)
        } else {
            None
        }
    }

    /// Ejecuta la poda por ventana deslizante sobre votos, timeouts, QCs emitidos, bloques y commits.
    pub fn prune(&mut self) -> (usize, usize, usize) {
        self.prune_at_view(self.highest_qc.view)
    }

    /// Ejecuta la poda por ventana deslizante usando `max(highest_qc.view, reference_view)` como vista de referencia (AUD10-A02).
    pub fn prune_at_view(&mut self, reference_view: ViewNumber) -> (usize, usize, usize) {
        let current_view = self.highest_qc.view.as_u64().max(reference_view.as_u64());
        let cutoff_view = current_view.saturating_sub(self.window_views);
        let max_future_view = current_view.saturating_add(MAX_FUTURE_VIEW_WINDOW);
        let orphan_cutoff = current_view.saturating_sub(self.window_views.saturating_mul(2));

        // 1. Poda de votos, timeouts y QCs emitidos fuera de [cutoff_view..=max_future_view] (AUD9-A02)
        let initial_votes = self.votes.len();
        self.votes.retain(|(_committee, _hash, view, _height), _| {
            let v = view.as_u64();
            v >= cutoff_view && v <= max_future_view
        });
        self.voted_in_view.retain(|(_committee, view, _voter), _| {
            let v = view.as_u64();
            v >= cutoff_view && v <= max_future_view
        });
        self.timeout_votes.retain(|(_committee, view), _| {
            let v = view.as_u64();
            v >= cutoff_view && v <= max_future_view
        });
        self.certified_timeout_views
            .retain(|&v| v >= cutoff_view && v <= max_future_view);
        self.emitted_qcs.retain(|(_, _, view, _)| {
            let v = view.as_u64();
            v >= cutoff_view && v <= max_future_view
        });
        let pruned_votes = initial_votes.saturating_sub(self.votes.len());

        // 2. AUD9-A07: Recolectar TODA la cadena de ancestros no comprometidos desde `highest_qc.block_hash`
        // hasta el primer bloque ya comprometido (o génesis) para impedir Liveness Halt en `process_commit()`.
        let mut protected_ancestors = HashSet::new();
        let mut cursor = self.highest_qc.block_hash;
        while !cursor.is_zero()
            && !self.committed_blocks.contains(&cursor)
            && protected_ancestors.insert(cursor)
        {
            if let Some(b) = self.blocks.get(&cursor) {
                cursor = b.header.parent_hash;
            } else {
                break;
            }
        }

        // Poda de bloques antiguos preservando la rama activa no comprometida
        let initial_blocks = self.blocks.len();
        self.blocks.retain(|hash, block| {
            if protected_ancestors.contains(hash) {
                return true;
            }
            if self.committed_blocks.contains(hash) {
                block.header.view.as_u64() >= cutoff_view
            } else {
                block.header.view.as_u64() >= orphan_cutoff
            }
        });
        let mut pruned_blocks = initial_blocks.saturating_sub(self.blocks.len());

        // 3. Poda de committed_blocks excedentes de la ventana máxima
        let initial_committed = self.committed_order.len();
        while self.committed_order.len() > self.max_committed_blocks {
            if let Some(oldest) = self.committed_order.pop_front() {
                self.committed_blocks.remove(&oldest);
                if self.blocks.remove(&oldest).is_some() {
                    pruned_blocks += 1;
                }
            }
        }
        let pruned_committed = initial_committed.saturating_sub(self.committed_order.len());

        (pruned_votes, pruned_blocks, pruned_committed)
    }

    /// Retorna los bloques finalizados.
    pub fn committed_blocks(&self) -> &HashSet<Hash512> {
        &self.committed_blocks
    }
}

impl Default for ConsensusState {
    fn default() -> Self {
        Self::new()
    }
}
