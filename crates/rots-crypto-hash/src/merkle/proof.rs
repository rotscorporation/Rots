//! Prueba de inclusión de Merkle determinista y verificable.

use crate::error::CryptoHashError;
use crate::hasher::{combine_merkle_nodes, combine_promoted_merkle_node};
use crate::hash512::Hash512;
use crate::merkle::node::{Direction, ProofStep};

/// Profundidad máxima permitida en una prueba de Merkle (anti-DoS: cubre hasta 2^64 hojas).
pub const MAX_MERKLE_PROOF_STEPS: usize = 64;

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

    /// Longitud exacta en bytes de esta prueba en su formato binario canónico.
    /// Formato: `leaf_index(u64) + total_leaves(u64) + steps_len(u32) + steps * (dir:u8 + hash:64B)`.
    #[inline]
    pub fn serialized_len(&self) -> usize {
        8 + 8 + 4 + self.steps.len().saturating_mul(1 + 64)
    }

    /// Serializa la prueba de Merkle a bytes canónicos.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.serialized_len());
        buf.extend_from_slice(&(self.leaf_index as u64).to_le_bytes());
        buf.extend_from_slice(&(self.total_leaves as u64).to_le_bytes());
        buf.extend_from_slice(&(self.steps.len() as u32).to_le_bytes());
        for step in &self.steps {
            let dir_byte = match step.direction {
                Direction::Left => 0u8,
                Direction::Right => 1u8,
                Direction::Promoted => 2u8,
            };
            buf.push(dir_byte);
            buf.extend_from_slice(step.sibling_hash.as_bytes());
        }
        buf
    }

    /// Deserializa una prueba de Merkle desde bytes canónicos, devolviendo `(MerkleProof, bytes_consumidos)`.
    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, usize), CryptoHashError> {
        if bytes.len() < 20 {
            return Err(CryptoHashError::InvalidProof);
        }
        let leaf_index = usize::try_from(u64::from_le_bytes(bytes[0..8].try_into().unwrap()))
            .map_err(|_| CryptoHashError::InvalidProof)?;
        let total_leaves = usize::try_from(u64::from_le_bytes(bytes[8..16].try_into().unwrap()))
            .map_err(|_| CryptoHashError::InvalidProof)?;
        let steps_len = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
        if steps_len > MAX_MERKLE_PROOF_STEPS {
            return Err(CryptoHashError::InvalidProof);
        }
        let total_len = 20usize
            .checked_add(steps_len.saturating_mul(65))
            .ok_or(CryptoHashError::InvalidProof)?;
        if bytes.len() < total_len {
            return Err(CryptoHashError::InvalidProof);
        }
        let mut offset = 20usize;
        let mut steps = Vec::with_capacity(steps_len);
        for _ in 0..steps_len {
            let direction = match bytes[offset] {
                0 => Direction::Left,
                1 => Direction::Right,
                2 => Direction::Promoted,
                _ => return Err(CryptoHashError::InvalidProof),
            };
            offset += 1;
            let sibling_hash = Hash512::try_from_slice(&bytes[offset..offset + 64])?;
            offset += 64;
            steps.push(ProofStep {
                direction,
                sibling_hash,
            });
        }
        Ok((
            Self {
                leaf_index,
                total_leaves,
                steps,
            },
            offset,
        ))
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

    /// Verifica la prueba aplicando `hash_merkle_leaf` (separación de dominio `DOMAIN_MERKLE_LEAF`)
    /// sobre el elemento crudo para impedir que nodos internos o raíces se presenten como hojas.
    pub fn verify_raw(&self, expected_root: &Hash512, raw_item: &[u8]) -> bool {
        let leaf_hash = crate::hasher::hash_merkle_leaf(raw_item);
        self.verify(expected_root, &leaf_hash)
    }

    /// Verifica la prueba exigiendo además coincidencia exacta con `expected_total_leaves`.
    pub fn verify_with_leaf_count(
        &self,
        expected_root: &Hash512,
        leaf_hash: &Hash512,
        expected_total_leaves: usize,
    ) -> bool {
        if self.total_leaves != expected_total_leaves {
            return false;
        }
        self.verify(expected_root, leaf_hash)
    }

    /// AUD-M04: Verifica la prueba aplicando `DOMAIN_MERKLE_LEAF` sobre `raw_item` y exigiendo
    /// coincidencia exacta con `expected_total_leaves` (defensa completa contra segunda preimagen).
    pub fn verify_raw_with_leaf_count(
        &self,
        expected_root: &Hash512,
        raw_item: &[u8],
        expected_total_leaves: usize,
    ) -> bool {
        if self.total_leaves != expected_total_leaves {
            return false;
        }
        self.verify_raw(expected_root, raw_item)
    }
}
