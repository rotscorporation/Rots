//! Capa de vista transaccional superpuesta (UtxoOverlay) completa para simulación especulativa sin clonación.

use std::collections::{HashMap, HashSet};
use rots_crypto_hash::Hash512;
use rots_crypto_zk::{PedersenCommitment, PqcNullifier};
use rots_tx::OutPoint;

use crate::entry::UtxoEntry;
use crate::set::UtxoSet;

/// Vista superpuesta de deltas completos sobre un conjunto UTXO base (incluye UTXOs,
/// Nullifiers, hojas gastadas y nuevas hojas del acumulador PQC).
#[derive(Clone, Debug)]
pub struct UtxoOverlay<'a> {
    base: &'a UtxoSet,
    deltas: HashMap<OutPoint, Option<UtxoEntry>>,
    spent_nullifiers: HashSet<PqcNullifier>,
    spent_leaves: HashSet<u64>,
    added_leaves: Vec<(Hash512, PedersenCommitment, Hash512)>,
}

impl<'a> UtxoOverlay<'a> {
    /// Inicializa una nueva capa superpuesta sobre el conjunto UTXO base.
    pub fn new(base: &'a UtxoSet) -> Self {
        Self {
            base,
            deltas: HashMap::new(),
            spent_nullifiers: HashSet::new(),
            spent_leaves: HashSet::new(),
            added_leaves: Vec::new(),
        }
    }

    /// Consulta una entrada en el overlay o en el conjunto base.
    pub fn get(&self, outpoint: &OutPoint) -> Option<&UtxoEntry> {
        if let Some(delta) = self.deltas.get(outpoint) {
            delta.as_ref()
        } else {
            self.base.get(outpoint)
        }
    }

    /// Comprueba la existencia de un outpoint no gastado en la vista.
    pub fn contains(&self, outpoint: &OutPoint) -> bool {
        self.get(outpoint).is_some()
    }

    /// Inserta una nueva entrada en el overlay.
    pub fn insert(&mut self, outpoint: OutPoint, entry: UtxoEntry) {
        self.deltas.insert(outpoint, Some(entry));
    }

    /// Marca un outpoint como consumido en el delta del overlay.
    pub fn remove(&mut self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        if let Some(entry) = self.get(outpoint).cloned() {
            self.deltas.insert(*outpoint, None);
            Some(entry)
        } else {
            None
        }
    }

    /// Comprueba si un nullifier ya fue gastado en base o en el overlay.
    pub fn is_nullifier_spent(&self, nullifier: &PqcNullifier) -> bool {
        self.spent_nullifiers.contains(nullifier) || self.base.nullifier_set().is_spent(nullifier)
    }

    /// Marca un nullifier como gastado en el overlay.
    pub fn mark_nullifier_spent(&mut self, nullifier: PqcNullifier) {
        self.spent_nullifiers.insert(nullifier);
    }

    /// Comprueba si una hoja del acumulador ya fue gastada en base o en el overlay.
    pub fn is_leaf_spent(&self, leaf_index: u64) -> bool {
        self.spent_leaves.contains(&leaf_index) || self.base.is_leaf_spent(leaf_index)
    }

    /// Marca una hoja del acumulador como gastada en el overlay.
    pub fn mark_leaf_spent(&mut self, leaf_index: u64) {
        self.spent_leaves.insert(leaf_index);
    }

    /// Encola una nueva hoja confidencial PQC (compromiso acumulador, Pedersen y propietario).
    pub fn push_leaf(
        &mut self,
        pqc_commitment: Hash512,
        pedersen: PedersenCommitment,
        owner: Hash512,
    ) {
        self.added_leaves.push((pqc_commitment, pedersen, owner));
    }

    /// Aplica los cambios acumulados de este overlay directamente sobre un UtxoSet mutable de destino.
    pub fn commit_to(self, target: &mut UtxoSet) {
        for (outpoint, entry_opt) in self.deltas {
            if let Some(entry) = entry_opt {
                target.insert(outpoint, entry);
            } else {
                target.remove(&outpoint);
            }
        }
        for nullifier in self.spent_nullifiers {
            let _ = target.nullifier_set_mut().mark_spent(nullifier);
        }
        for leaf_idx in self.spent_leaves {
            target.mark_leaf_spent(leaf_idx);
        }
        for (pqc_comm, pedersen, owner) in self.added_leaves {
            if target.commitment_tree_mut().append(pqc_comm).is_ok() {
                target.append_leaf_commitment_with_owner(pedersen, owner);
            }
        }
    }

    /// Convierte el overlay en un UtxoSet consolidado.
    pub fn to_utxo_set(&self) -> UtxoSet {
        let mut set = self.base.clone();
        self.clone().commit_to(&mut set);
        set
    }
}
