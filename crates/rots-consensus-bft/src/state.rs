//! Estado en memoria del consenso BFT, árbol de bloques y acumulador de votos.

use std::collections::{HashMap, HashSet, VecDeque};
use rots_consensus_types::{Block, QuorumCertificate, ValidatorSet, ViewNumber, Vote};
use rots_crypto_hash::Hash512;

use crate::error::BftError;

/// Ventana por defecto de vistas para la poda de estado de consenso en memoria (~33 minutos a 2s/vista).
pub const DEFAULT_PRUNING_WINDOW_VIEWS: u64 = 1_000;

/// Cantidad máxima de bloques finalizados retenidos en memoria para la ventana de búsqueda O(1).
pub const DEFAULT_COMMITTED_BLOCKS_WINDOW: usize = 1_000;

/// Estado integral de consenso: almacenamiento de bloques, votos pendientes y bloques finalizados.
#[derive(Clone, Debug)]
pub struct ConsensusState {
    /// Bloques recibidos indexados por su Hash512.
    pub blocks: HashMap<Hash512, Block>,
    /// Acumulador de votos agrupados por `(block_hash, view)`.
    pub votes: HashMap<(Hash512, ViewNumber), Vec<Vote>>,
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
            highest_qc: QuorumCertificate::genesis(),
            committed_blocks: HashSet::new(),
            committed_order: VecDeque::new(),
            window_views,
            max_committed_blocks,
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

    /// Almacena un bloque recibido.
    pub fn add_block(&mut self, block: Block) {
        self.blocks.insert(block.block_hash(), block);
    }

    /// Consulta un bloque por su hash.
    pub fn get_block(&self, hash: &Hash512) -> Option<&Block> {
        self.blocks.get(hash)
    }

    /// Ingesta un voto individual, valida su autenticidad criptográfica y, si alcanza quórum, genera un QC.
    pub fn add_vote(
        &mut self,
        vote: Vote,
        validator_set: &ValidatorSet,
    ) -> Result<Option<QuorumCertificate>, BftError> {
        // 1. Verificamos la firma post-cuántica y pertenencia al comité
        vote.verify(validator_set)?;

        let key = (vote.block_hash, vote.view);
        let votes_list = self.votes.entry(key).or_default();

        // 2. Prevenir doble voto del mismo validador
        if votes_list.iter().any(|v| v.voter == vote.voter) {
            return Err(BftError::DuplicateVote(vote.voter));
        }

        votes_list.push(vote.clone());

        // 3. Verificamos si la acumulación de votos supera el umbral supermayoritario (> 2/3)
        let mut accumulated_weight: u64 = 0;
        let mut signatures = Vec::with_capacity(votes_list.len());

        for v in votes_list.iter() {
            if let Some(val_info) = validator_set.get(&v.voter) {
                accumulated_weight += val_info.weight;
                signatures.push((v.voter, v.signature.clone()));
            }
        }

        if validator_set.has_quorum(accumulated_weight) {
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

    /// Evalúa la regla de finalidad (Commit Rule):
    /// En el modelo formal de 2-Chain HotStuff: si el bloque B extiende a B_parent en vistas estrictamente
    /// consecutivas (view(B) == view(B_parent) + 1) y B obtiene un QC (new_qc.block_hash == B.hash),
    /// entonces B_parent (y cualquier ancestro no finalizado previo en esa rama) queda irrevocablemente
    /// comprometido (finalidad definitiva).
    pub fn process_commit(&mut self, new_qc: &QuorumCertificate) -> Option<Hash512> {
        let block = self.blocks.get(&new_qc.block_hash)?;
        let parent_hash = block.header.parent_hash;

        // Si el padre ya fue comprometido o es el bloque Génesis, no se vuelve a comprometer
        if parent_hash.is_zero() || self.committed_blocks.contains(&parent_hash) {
            return None;
        }

        // Obtener el bloque padre para verificar la regla estricta de 2-Chain HotStuff
        let parent_block = self.blocks.get(&parent_hash)?;

        // Regla estricta de 2-Chain HotStuff:
        // 1. Enlace directo de justificación: el bloque actual B justifica a su padre inmediato (justify_qc.block_hash == parent_hash)
        // 2. Vistas estrictamente consecutivas: view(B) == view(B_parent) + 1
        // Si existen vistas intermedias fallidas o con timeout (view(B) > view(B_parent) + 1),
        // no se puede comprometer el bloque anterior de manera directa sin un enlace contiguo consecutivo.
        if block.header.justify_qc.block_hash == parent_hash
            && block.header.view == parent_block.header.view.next()
        {
            let mut to_commit = Vec::new();
            let mut curr = parent_hash;
            while !curr.is_zero() && !self.committed_blocks.contains(&curr) {
                to_commit.push(curr);
                if let Some(b) = self.blocks.get(&curr) {
                    curr = b.header.parent_hash;
                } else {
                    break;
                }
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

            // Aplicar política de poda y ventana deslizante
            self.prune();

            Some(parent_hash)
        } else {
            None
        }
    }

    /// Ejecuta la poda por ventana deslizante sobre las tres estructuras en memoria:
    /// 1. Votos de vistas anteriores al horizonte de finalidad (`highest_qc.view - window_views`).
    /// 2. Bloques cuya vista sea anterior al horizonte de finalidad.
    /// 3. Bloques finalizados en `committed_blocks` que excedan la capacidad máxima `max_committed_blocks`.
    ///
    /// Retorna una tupla con la cantidad de elementos purgados: `(votos_purgados, bloques_purgados, commits_purgados)`.
    pub fn prune(&mut self) -> (usize, usize, usize) {
        let current_view = self.highest_qc.view.as_u64();
        let cutoff_view = current_view.saturating_sub(self.window_views);

        // 1. Poda de votos anteriores al horizonte de corte
        let initial_votes = self.votes.len();
        self.votes.retain(|(_hash, view), _| view.as_u64() >= cutoff_view);
        let pruned_votes = initial_votes.saturating_sub(self.votes.len());

        // 2. Poda de bloques anteriores al horizonte de corte
        let initial_blocks = self.blocks.len();
        self.blocks.retain(|_hash, block| block.header.view.as_u64() >= cutoff_view);
        let pruned_blocks = initial_blocks.saturating_sub(self.blocks.len());

        // 3. Poda de committed_blocks excedentes de la ventana máxima
        let initial_committed = self.committed_order.len();
        while self.committed_order.len() > self.max_committed_blocks {
            if let Some(oldest) = self.committed_order.pop_front() {
                self.committed_blocks.remove(&oldest);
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
