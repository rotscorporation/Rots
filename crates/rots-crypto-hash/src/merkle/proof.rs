//! Prueba de inclusión de Merkle determinista y verificable.

use crate::hasher::{combine_merkle_nodes, combine_promoted_merkle_node};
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

    /// Verifica que esta prueba reconstituye fielmente la raíz de Merkle esperada
    /// y que su estructura de direcciones corresponde exactamente a `(leaf_index, total_leaves)`.
    pub fn verify(&self, expected_root: &Hash512, leaf_hash: &Hash512) -> bool {
        if self.total_leaves == 0 || self.leaf_index >= self.total_leaves {
            return false;
        }

        let mut current = *leaf_hash;
        let mut idx = self.leaf_index;
        let mut level_len = self.total_leaves;
        let mut step_iter = self.steps.iter();

        while level_len > 1 {
            let step = match step_iter.next() {
                Some(s) => s,
                None => return false,
            };

            let is_even = idx.is_multiple_of(2);
            if is_even {
                if idx + 1 < level_len {
                    if step.direction != Direction::Right {
                        return false;
                    }
                    current = combine_merkle_nodes(&current, &step.sibling_hash);
                } else {
                    if step.direction != Direction::Promoted || step.sibling_hash != Hash512::ZERO {
                        return false;
                    }
                    current = combine_promoted_merkle_node(&current);
                }
            } else {
                if step.direction != Direction::Left {
                    return false;
                }
                current = combine_merkle_nodes(&step.sibling_hash, &current);
            }

            idx /= 2;
            level_len = level_len.div_ceil(2);
        }

        if step_iter.next().is_some() {
            return false;
        }

        &current == expected_root
    }
}
