//! Capa de vista transaccional superpuesta (UtxoOverlay) para simulación especulativa sin clonación (VULN-09).

use std::collections::HashMap;
use rots_tx::OutPoint;

use crate::entry::UtxoEntry;
use crate::set::UtxoSet;

/// Vista superpuesta de deltas sobre un conjunto UTXO base sin duplicar memoria.
#[derive(Clone, Debug)]
pub struct UtxoOverlay<'a> {
    base: &'a UtxoSet,
    deltas: HashMap<OutPoint, Option<UtxoEntry>>,
}

impl<'a> UtxoOverlay<'a> {
    /// Inicializa una nueva capa superpuesta sobre el conjunto UTXO base.
    pub fn new(base: &'a UtxoSet) -> Self {
        Self {
            base,
            deltas: HashMap::new(),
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

    /// Aplica los cambios acumulados de este overlay directamente sobre un UtxoSet mutable de destino.
    pub fn commit_to(self, target: &mut UtxoSet) {
        for (outpoint, entry_opt) in self.deltas {
            if let Some(entry) = entry_opt {
                target.insert(outpoint, entry);
            } else {
                target.remove(&outpoint);
            }
        }
    }

    /// Convierte el overlay en un UtxoSet consolidado.
    pub fn to_utxo_set(&self) -> UtxoSet {
        let mut set = self.base.clone();
        for (outpoint, entry_opt) in &self.deltas {
            if let Some(entry) = entry_opt {
                set.insert(*outpoint, entry.clone());
            } else {
                set.remove(outpoint);
            }
        }
        set
    }
}
