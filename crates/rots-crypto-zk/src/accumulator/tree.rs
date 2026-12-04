//! Árbol Acumulador de Compromisos Post-Cuántico (PQC Commitment Accumulator Tree).
//!
//! Implementa un árbol de Merkle incremental de 32 niveles respaldado por BLAKE3-512
//! con inserciones `append` y generación de pruebas `prove_membership` en $O(\log N)$
//! (exactamente 32 hashes por inserción en lugar de reconstruir el árbol completo).

use std::collections::VecDeque;
use rots_crypto_hash::{hash512_with_domain, Hash512};
use crate::error::ZkError;

/// Profundidad estándar del árbol acumulador (32 niveles = hasta 4.294.967.296 hojas).
pub const ACCUMULATOR_TREE_DEPTH: usize = 32;

/// Cantidad máxima de raíces históricas recientes mantenidas en memoria (ventana de anclas válidas).
pub const MAX_CACHED_ROOTS: usize = 2048;

/// Dominios de separación de hash para nodos internos y hojas vacías
pub const DOMAIN_ACCUMULATOR_NODE: &[u8] = b"ROTS-PQC-ACCUMULATOR-NODE-V1";
pub const DOMAIN_ACCUMULATOR_EMPTY: &[u8] = b"ROTS-PQC-ACCUMULATOR-EMPTY-V1";

/// Precalcula las raíces vacías para cada nivel del árbol.
fn compute_empty_roots() -> [Hash512; ACCUMULATOR_TREE_DEPTH + 1] {
    let mut empty = [Hash512::from_bytes([0u8; 64]); ACCUMULATOR_TREE_DEPTH + 1];
    empty[0] = hash512_with_domain(DOMAIN_ACCUMULATOR_EMPTY, b"EMPTY_LEAF");
    for i in 0..ACCUMULATOR_TREE_DEPTH {
        let mut data = [0u8; 128];
        data[0..64].copy_from_slice(empty[i].as_bytes());
        data[64..128].copy_from_slice(empty[i].as_bytes());
        empty[i + 1] = hash512_with_domain(DOMAIN_ACCUMULATOR_NODE, &data);
    }
    empty
}

/// Computa el hash de un nodo interno combinando el hijo izquierdo y el hijo derecho.
#[inline]
pub fn hash_accumulator_node(left: &Hash512, right: &Hash512) -> Hash512 {
    let mut data = [0u8; 128];
    data[0..64].copy_from_slice(left.as_bytes());
    data[64..128].copy_from_slice(right.as_bytes());
    hash512_with_domain(DOMAIN_ACCUMULATOR_NODE, &data)
}

/// Rama de autenticación de Merkle para demostrar pertenencia de una salida en el acumulador.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MerkleBranch {
    /// Índice de la hoja en el árbol (posición de 0 a 2^32 - 1).
    pub leaf_index: u64,
    /// Vector de hashes de nodos hermanos (exactamente ACCUMULATOR_TREE_DEPTH elementos).
    pub auth_path: Vec<Hash512>,
}

impl MerkleBranch {
    /// Crea una nueva rama de autenticación verificando su longitud y límites de índice.
    pub fn new(leaf_index: u64, auth_path: Vec<Hash512>) -> Result<Self, ZkError> {
        if leaf_index >= (1u64 << ACCUMULATOR_TREE_DEPTH) {
            return Err(ZkError::Serialization(format!(
                "Índice de hoja fuera de rango: {} >= {} (máximo permitido para profundidad {})",
                leaf_index,
                1u64 << ACCUMULATOR_TREE_DEPTH,
                ACCUMULATOR_TREE_DEPTH
            )));
        }
        if auth_path.len() != ACCUMULATOR_TREE_DEPTH {
            return Err(ZkError::Serialization(format!(
                "Ruta de autenticación inválida: se esperaban {} hashes, se recibieron {}",
                ACCUMULATOR_TREE_DEPTH,
                auth_path.len()
            )));
        }
        Ok(Self {
            leaf_index,
            auth_path,
        })
    }

    /// Verifica que la hoja pertenezca a la raíz especificada siguiendo la ruta de autenticación.
    pub fn verify(&self, leaf: &Hash512, expected_root: &Hash512) -> bool {
        if self.leaf_index >= (1u64 << ACCUMULATOR_TREE_DEPTH) {
            return false;
        }
        if self.auth_path.len() != ACCUMULATOR_TREE_DEPTH {
            return false;
        }

        let mut current = *leaf;
        for (depth, sibling) in self.auth_path.iter().enumerate() {
            let bit = (self.leaf_index >> depth) & 1;
            current = if bit == 0 {
                hash_accumulator_node(&current, sibling)
            } else {
                hash_accumulator_node(sibling, &current)
            };
        }

        &current == expected_root
    }

    /// Serializa la rama a formato binario (8B leaf_index + 32 * 64B hashes = 2056 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(8 + ACCUMULATOR_TREE_DEPTH * 64);
        bytes.extend_from_slice(&self.leaf_index.to_le_bytes());
        for hash in &self.auth_path {
            bytes.extend_from_slice(hash.as_bytes());
        }
        bytes
    }

    /// Deserializa la rama a partir de bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        let expected_len = 8 + ACCUMULATOR_TREE_DEPTH * 64;
        if bytes.len() != expected_len {
            return Err(ZkError::Serialization(format!(
                "Longitud de MerkleBranch inválida: esperados {} bytes, encontrados {}",
                expected_len,
                bytes.len()
            )));
        }

        let leaf_index = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        if leaf_index >= (1u64 << ACCUMULATOR_TREE_DEPTH) {
            return Err(ZkError::Serialization(format!(
                "Índice de hoja fuera de rango en MerkleBranch deserializada: {} >= {} (profundidad {})",
                leaf_index,
                1u64 << ACCUMULATOR_TREE_DEPTH,
                ACCUMULATOR_TREE_DEPTH
            )));
        }
        let mut auth_path = Vec::with_capacity(ACCUMULATOR_TREE_DEPTH);

        let mut offset = 8;
        for _ in 0..ACCUMULATOR_TREE_DEPTH {
            let hash_bytes: [u8; 64] = bytes[offset..offset + 64].try_into().unwrap();
            auth_path.push(Hash512::from_bytes(hash_bytes));
            offset += 64;
        }

        Ok(Self {
            leaf_index,
            auth_path,
        })
    }
}

/// Árbol acumulador incremental de compromisos post-cuántico con actualización $O(\log N)$.
#[derive(Clone, Debug)]
pub struct CommitmentTree {
    /// Número total de hojas insertadas.
    leaves_count: u64,
    /// Capas pobladas del árbol: `levels[0]` son las hojas y `levels[depth][idx]` es el nodo interno.
    levels: Vec<Vec<Hash512>>,
    /// Historial completo de raíces recientes para aceptar anclas válidas y soportar `rollback_to`.
    cached_roots: VecDeque<Hash512>,
    /// Raíces vacías precalculadas para cada nivel.
    empty_roots: [Hash512; ACCUMULATOR_TREE_DEPTH + 1],
    /// Raíz actual del árbol.
    current_root: Hash512,
}

impl PartialEq for CommitmentTree {
    fn eq(&self, other: &Self) -> bool {
        self.leaves_count == other.leaves_count
            && self.current_root == other.current_root
            && self.levels[0] == other.levels[0]
    }
}

impl Eq for CommitmentTree {}

impl Default for CommitmentTree {
    fn default() -> Self {
        Self::new()
    }
}

impl CommitmentTree {
    /// Inicializa un nuevo árbol acumulador vacío de 32 niveles.
    pub fn new() -> Self {
        let empty_roots = compute_empty_roots();
        let current_root = empty_roots[ACCUMULATOR_TREE_DEPTH];
        let mut cached_roots = VecDeque::with_capacity(MAX_CACHED_ROOTS);
        cached_roots.push_back(current_root);
        let levels = vec![Vec::new(); ACCUMULATOR_TREE_DEPTH + 1];

        Self {
            leaves_count: 0,
            levels,
            cached_roots,
            empty_roots,
            current_root,
        }
    }

    /// Retorna la cantidad de compromisos actualmente acumulados.
    pub fn len(&self) -> u64 {
        self.leaves_count
    }

    /// Comprueba si el árbol acumulador está vacío.
    pub fn is_empty(&self) -> bool {
        self.leaves_count == 0
    }

    /// Retorna una referencia a la lista ordenada de hojas del acumulador.
    #[inline]
    pub fn leaves(&self) -> &[Hash512] {
        &self.levels[0]
    }

    /// Retorna la raíz actual del árbol acumulador.
    pub fn root(&self) -> Hash512 {
        self.current_root
    }

    /// Comprueba si una raíz proporcionada es la actual o una raíz histórica reciente válida.
    pub fn is_valid_root(&self, root: &Hash512) -> bool {
        self.cached_roots.contains(root)
    }

    /// Inserta un nuevo compromiso en $O(\log N)$ actualizando únicamente la ruta hasta la raíz.
    pub fn append(&mut self, commitment: Hash512) -> Result<u64, ZkError> {
        let max_leaves = 1u64 << ACCUMULATOR_TREE_DEPTH;
        if self.leaves_count >= max_leaves {
            return Err(ZkError::TreeFull);
        }

        let index = self.leaves_count;
        self.levels[0].push(commitment);
        self.leaves_count += 1;

        // Actualización incremental O(log N) a lo largo de los 32 niveles
        let mut cur_idx = index as usize;
        let mut cur_hash = commitment;
        for depth in 0..ACCUMULATOR_TREE_DEPTH {
            let parent_idx = cur_idx >> 1;
            let (left, right) = if cur_idx & 1 == 0 {
                let r = self.levels[depth]
                    .get(cur_idx + 1)
                    .copied()
                    .unwrap_or(self.empty_roots[depth]);
                (cur_hash, r)
            } else {
                let l = self.levels[depth][cur_idx - 1];
                (l, cur_hash)
            };
            cur_hash = hash_accumulator_node(&left, &right);
            if parent_idx < self.levels[depth + 1].len() {
                self.levels[depth + 1][parent_idx] = cur_hash;
            } else {
                self.levels[depth + 1].push(cur_hash);
            }
            cur_idx = parent_idx;
        }

        self.current_root = cur_hash;
        if self.cached_roots.len() >= MAX_CACHED_ROOTS {
            self.cached_roots.pop_front();
        }
        self.cached_roots.push_back(self.current_root);

        Ok(index)
    }

    /// Revierte el árbol acumulador a `target_count` hojas preservando consistencia de niveles y caché.
    pub fn rollback_to(&mut self, target_count: u64) {
        if target_count >= self.leaves_count {
            return;
        }
        let removed = (self.leaves_count - target_count) as usize;
        let target = target_count as usize;
        self.levels[0].truncate(target);
        self.leaves_count = target_count;

        if target == 0 {
            for depth in 1..=ACCUMULATOR_TREE_DEPTH {
                self.levels[depth].clear();
            }
            self.current_root = self.empty_roots[ACCUMULATOR_TREE_DEPTH];
        } else {
            // Truncar cada nivel al tamaño exacto ceil(target / 2^depth) y recomputar el borde derecho en O(log N)
            let mut cur_len = target;
            for depth in 0..ACCUMULATOR_TREE_DEPTH {
                let parent_len = cur_len.div_ceil(2);
                self.levels[depth + 1].truncate(parent_len);
                let last_parent = parent_len - 1;
                let left_idx = last_parent * 2;
                let left = self.levels[depth][left_idx];
                let right = self.levels[depth]
                    .get(left_idx + 1)
                    .copied()
                    .unwrap_or(self.empty_roots[depth]);
                self.levels[depth + 1][last_parent] = hash_accumulator_node(&left, &right);
                cur_len = parent_len;
            }
            self.current_root = self.levels[ACCUMULATOR_TREE_DEPTH][0];
        }

        for _ in 0..removed {
            self.cached_roots.pop_back();
        }
        if self.cached_roots.is_empty() || self.cached_roots.back() != Some(&self.current_root) {
            if self.cached_roots.len() >= MAX_CACHED_ROOTS {
                self.cached_roots.pop_front();
            }
            self.cached_roots.push_back(self.current_root);
        }
    }

    /// Genera la prueba de membresía (MerkleBranch) en $O(\log N)$ leyendo directamente los niveles.
    pub fn prove_membership(&self, leaf_index: u64) -> Result<MerkleBranch, ZkError> {
        if leaf_index >= self.leaves_count {
            return Err(ZkError::LeafNotFound(leaf_index));
        }

        let mut auth_path = Vec::with_capacity(ACCUMULATOR_TREE_DEPTH);
        let mut current_index = leaf_index as usize;

        for depth in 0..ACCUMULATOR_TREE_DEPTH {
            let sibling_index = current_index ^ 1;
            let sibling_hash = self.levels[depth]
                .get(sibling_index)
                .copied()
                .unwrap_or(self.empty_roots[depth]);
            auth_path.push(sibling_hash);
            current_index >>= 1;
        }

        MerkleBranch::new(leaf_index, auth_path)
    }
}

/// Árbol acumulador incremental de 32 niveles nativo en Poseidon2-Goldilocks
/// compatible 1-a-1 con las restricciones in-circuit de `ConfidentialSpendAir` (cierra ZK-01).
#[derive(Clone, Debug)]
pub struct Poseidon2CommitmentTree {
    leaves_count: u64,
    levels: Vec<Vec<[crate::stark::goldilocks::GoldilocksField; 4]>>,
    cached_roots: VecDeque<[crate::stark::goldilocks::GoldilocksField; 4]>,
    empty_roots: [[crate::stark::goldilocks::GoldilocksField; 4]; ACCUMULATOR_TREE_DEPTH + 1],
    current_root: [crate::stark::goldilocks::GoldilocksField; 4],
}

impl Default for Poseidon2CommitmentTree {
    fn default() -> Self {
        Self::new()
    }
}

impl Poseidon2CommitmentTree {
    pub fn new() -> Self {
        use crate::stark::goldilocks::GoldilocksField;
        use crate::stark::poseidon2::poseidon2_merkle_node;

        let mut empty_roots = [[GoldilocksField::ZERO; 4]; ACCUMULATOR_TREE_DEPTH + 1];
        for i in 0..ACCUMULATOR_TREE_DEPTH {
            empty_roots[i + 1] = poseidon2_merkle_node(&empty_roots[i], &empty_roots[i]);
        }
        let current_root = empty_roots[ACCUMULATOR_TREE_DEPTH];
        let mut cached_roots = VecDeque::with_capacity(MAX_CACHED_ROOTS);
        cached_roots.push_back(current_root);
        Self {
            leaves_count: 0,
            levels: vec![Vec::new(); ACCUMULATOR_TREE_DEPTH + 1],
            cached_roots,
            empty_roots,
            current_root,
        }
    }

    pub fn root(&self) -> [crate::stark::goldilocks::GoldilocksField; 4] {
        self.current_root
    }

    pub fn len(&self) -> u64 {
        self.leaves_count
    }

    pub fn is_empty(&self) -> bool {
        self.leaves_count == 0
    }

    pub fn is_valid_root(&self, root: &[crate::stark::goldilocks::GoldilocksField; 4]) -> bool {
        self.cached_roots.contains(root)
    }

    pub fn append(
        &mut self,
        leaf: [crate::stark::goldilocks::GoldilocksField; 4],
    ) -> Result<u64, ZkError> {
        use crate::stark::poseidon2::poseidon2_merkle_node;
        let max_leaves = 1u64 << ACCUMULATOR_TREE_DEPTH;
        if self.leaves_count >= max_leaves {
            return Err(ZkError::TreeFull);
        }
        let index = self.leaves_count;
        self.levels[0].push(leaf);
        self.leaves_count += 1;

        let mut cur_idx = index as usize;
        let mut cur_hash = leaf;
        for depth in 0..ACCUMULATOR_TREE_DEPTH {
            let parent_idx = cur_idx >> 1;
            let (left, right) = if cur_idx & 1 == 0 {
                let r = self.levels[depth]
                    .get(cur_idx + 1)
                    .copied()
                    .unwrap_or(self.empty_roots[depth]);
                (cur_hash, r)
            } else {
                (self.levels[depth][cur_idx - 1], cur_hash)
            };
            cur_hash = poseidon2_merkle_node(&left, &right);
            if parent_idx < self.levels[depth + 1].len() {
                self.levels[depth + 1][parent_idx] = cur_hash;
            } else {
                self.levels[depth + 1].push(cur_hash);
            }
            cur_idx = parent_idx;
        }
        self.current_root = cur_hash;
        if self.cached_roots.len() >= MAX_CACHED_ROOTS {
            self.cached_roots.pop_front();
        }
        self.cached_roots.push_back(self.current_root);
        Ok(index)
    }

    pub fn prove_siblings(
        &self,
        leaf_index: u64,
    ) -> Result<[[crate::stark::goldilocks::GoldilocksField; 4]; ACCUMULATOR_TREE_DEPTH], ZkError> {
        if leaf_index >= self.leaves_count {
            return Err(ZkError::LeafNotFound(leaf_index));
        }
        let mut siblings =
            [[crate::stark::goldilocks::GoldilocksField::ZERO; 4]; ACCUMULATOR_TREE_DEPTH];
        let mut cur_idx = leaf_index as usize;
        for depth in 0..ACCUMULATOR_TREE_DEPTH {
            let sib_idx = cur_idx ^ 1;
            siblings[depth] = self.levels[depth]
                .get(sib_idx)
                .copied()
                .unwrap_or(self.empty_roots[depth]);
            cur_idx >>= 1;
        }
        Ok(siblings)
    }
}
