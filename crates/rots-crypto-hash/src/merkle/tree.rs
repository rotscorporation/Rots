//! Implementación del árbol de Merkle BLAKE3-512 inmune a CVE-2012-2459.

use crate::error::CryptoHashError;
use crate::hasher::{combine_merkle_nodes, combine_promoted_merkle_node, hash_merkle_leaf};
use crate::hash512::Hash512;
use crate::merkle::node::{Direction, ProofStep};
use crate::merkle::proof::MerkleProof;

/// Árbol de Merkle criptográfico basado en BLAKE3-512.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleTree512 {
    /// Niveles del árbol: levels[0] son las hojas, levels[last] contiene únicamente la raíz.
    levels: Vec<Vec<Hash512>>,
}

impl MerkleTree512 {
    /// Construye un árbol a partir de un conjunto no vacío de hashes de hojas precomputados.
    pub fn from_leaves(leaves: &[Hash512]) -> Result<Self, CryptoHashError> {
        if leaves.is_empty() {
            return Err(CryptoHashError::EmptyMerkleTree);
        }

        let mut levels = Vec::new();
        levels.push(leaves.to_vec());

        let mut current_level = leaves.to_vec();
        while current_level.len() > 1 {
            let mut next_level = Vec::with_capacity(current_level.len().div_ceil(2));

            let mut i = 0;
            while i < current_level.len() {
                if i + 1 < current_level.len() {
                    let parent = combine_merkle_nodes(&current_level[i], &current_level[i + 1]);
                    next_level.push(parent);
                    i += 2;
                } else {
                    // Si el número de elementos es impar, no se promueve sin hashearlo. Se aplica
                    // un hash con etiqueta de dominio de separación b"ROTS-MERKLE-PROMOTED-NODE-V1"
                    // para evitar colisiones de raíz entre árboles con distinto número de hojas.
                    let promoted = combine_promoted_merkle_node(&current_level[i]);
                    next_level.push(promoted);
                    i += 1;
                }
            }

            levels.push(next_level.clone());
            current_level = next_level;
        }

        Ok(Self { levels })
    }

    /// Construye un árbol a partir de elementos crudos, aplicando el prefijo de dominio canónico a cada hoja.
    pub fn from_raw_items<T: AsRef<[u8]>>(items: &[T]) -> Result<Self, CryptoHashError> {
        if items.is_empty() {
            return Err(CryptoHashError::EmptyMerkleTree);
        }

        let mut leaf_hashes = Vec::with_capacity(items.len());
        for item in items {
            leaf_hashes.push(hash_merkle_leaf(item.as_ref()));
        }

        Self::from_leaves(&leaf_hashes)
    }

    /// Retorna la raíz de Merkle calculada (Hash512).
    pub fn root(&self) -> Hash512 {
        self.levels
            .last()
            .and_then(|lvl| lvl.first())
            .copied()
            .unwrap_or(Hash512::ZERO)
    }

    /// Retorna el número de hojas en el árbol.
    pub fn leaf_count(&self) -> usize {
        self.levels.first().map(|lvl| lvl.len()).unwrap_or(0)
    }

    /// Retorna una referencia a la lista de hojas originales.
    pub fn leaves(&self) -> &[Hash512] {
        self.levels.first().map(|lvl| lvl.as_slice()).unwrap_or(&[])
    }

    /// Genera una prueba de inclusión de Merkle para la hoja situada en el índice dado.
    pub fn generate_proof(&self, leaf_index: usize) -> Result<MerkleProof, CryptoHashError> {
        let total = self.leaf_count();
        if leaf_index >= total {
            return Err(CryptoHashError::LeafIndexOutOfBounds {
                index: leaf_index,
                total,
            });
        }

        let mut steps = Vec::new();
        let mut idx = leaf_index;

        // Recorremos los niveles hasta el penúltimo (antes de la raíz)
        for level in &self.levels[..self.levels.len() - 1] {
            let is_even = idx.is_multiple_of(2);
            if is_even {
                if idx + 1 < level.len() {
                    steps.push(ProofStep {
                        direction: Direction::Right,
                        sibling_hash: level[idx + 1],
                    });
                } else {
                    // Si es el elemento impar final sin hermano, se añade el paso de promoción con dominio separado
                    steps.push(ProofStep {
                        direction: Direction::Promoted,
                        sibling_hash: Hash512::ZERO,
                    });
                }
            } else {
                steps.push(ProofStep {
                    direction: Direction::Left,
                    sibling_hash: level[idx - 1],
                });
            }
            idx /= 2;
        }

        Ok(MerkleProof::new(leaf_index, total, steps))
    }
}
