//! Prueba de inclusión de Merkle determinista y verificable.

use crate::hasher::combine_merkle_nodes;
use crate::hash512::Hash512;
use crate::merkle::node::{Direction, ProofStep};

/// Prueba criptográfica que demuestra la pertenencia de una hoja a un árbol de Merkle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub total_leaves: usize,
    pub steps: Vec<ProofStep>,
}

impl MerkleProof {
    /// Crea una nueva prueba con sus pasos de verificación.
    pub fn new(leaf_index: usize, total_leaves: usize, steps: Vec<ProofStep>) -> Self {
        Self {
            leaf_index,
            total_leaves,
            steps,
        }
    }

    /// Verifica que esta prueba reconstituye fielmente la raíz de Merkle esperada.
    pub fn verify(&self, expected_root: &Hash512, leaf_hash: &Hash512) -> bool {
        if self.total_leaves == 0 || self.leaf_index >= self.total_leaves {
            return false;
        }

        let mut current = *leaf_hash;

        for step in &self.steps {
            current = match step.direction {
                Direction::Left => combine_merkle_nodes(&step.sibling_hash, &current),
                Direction::Right => combine_merkle_nodes(&current, &step.sibling_hash),
            };
        }

        &current == expected_root
    }
}
