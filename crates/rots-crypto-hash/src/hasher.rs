//! Funciones de hashing directo y streaming basadas en BLAKE3-512 y BLAKE3-256.

use crate::domain::{DOMAIN_MERKLE_LEAF, DOMAIN_MERKLE_NODE, DOMAIN_MERKLE_PROMOTED};
use crate::hash256::Hash256;
use crate::hash512::Hash512;

/// Hasher incremental configurable para hashing seguro con separación de dominio.
#[derive(Clone, Debug)]
pub struct Blake3XofHasher {
    inner: blake3::Hasher,
}

impl Blake3XofHasher {
    /// Inicializa un nuevo hasher limpio.
    pub fn new() -> Self {
        Self {
            inner: blake3::Hasher::new(),
        }
    }

    /// Inicializa un nuevo hasher prefijado con una etiqueta de dominio.
    pub fn new_with_domain(domain: &[u8]) -> Self {
        let mut hasher = Self::new();
        hasher.update(&(domain.len() as u64).to_le_bytes());
        hasher.update(domain);
        hasher
    }

    /// Alimenta datos adicionales al flujo del hasher.
    #[inline]
    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.inner.update(data);
        self
    }

    /// Finaliza y produce un digest de 512 bits (64 bytes) mediante el XOF nativo de BLAKE3.
    pub fn finalize_512(&self) -> Hash512 {
        let mut output = [0u8; 64];
        let mut reader = self.inner.finalize_xof();
        reader.fill(&mut output);
        Hash512::from_bytes(output)
    }

    /// Finaliza y produce un digest de 256 bits (32 bytes).
    pub fn finalize_256(&self) -> Hash256 {
        let hash = self.inner.finalize();
        Hash256::from_bytes(*hash.as_bytes())
    }

    /// Extiende la salida XOF nativa de BLAKE3 llenando `output` con bytes pseudoaleatorios.
    pub fn finalize_xof(&self, output: &mut [u8]) {
        let mut reader = self.inner.finalize_xof();
        reader.fill(output);
    }
}

impl Default for Blake3XofHasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Calcula el hash directo BLAKE3-512 (64 bytes) de un buffer de datos.
pub fn hash512(data: &[u8]) -> Hash512 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(data);
    let mut output = [0u8; 64];
    let mut reader = hasher.finalize_xof();
    reader.fill(&mut output);
    Hash512::from_bytes(output)
}

/// Calcula el hash BLAKE3-512 con separación de dominio canónica.
pub fn hash512_with_domain(domain: &[u8], data: &[u8]) -> Hash512 {
    let mut hasher = Blake3XofHasher::new_with_domain(domain);
    hasher.update(data);
    hasher.finalize_512()
}

/// Calcula el hash directo BLAKE3-256 (32 bytes).
pub fn hash256(data: &[u8]) -> Hash256 {
    let hash = blake3::hash(data);
    Hash256::from_bytes(*hash.as_bytes())
}

/// Calcula el hash BLAKE3-256 con separación de dominio.
pub fn hash256_with_domain(domain: &[u8], data: &[u8]) -> Hash256 {
    let mut hasher = Blake3XofHasher::new_with_domain(domain);
    hasher.update(data);
    hasher.finalize_256()
}

/// Combina dos digests de 512 bits en un nodo interno del árbol de Merkle utilizando
/// la separación de dominio canónica y estructurada de `Blake3XofHasher`.
#[inline]
pub fn combine_merkle_nodes(left: &Hash512, right: &Hash512) -> Hash512 {
    let mut hasher = Blake3XofHasher::new_with_domain(DOMAIN_MERKLE_NODE);
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    hasher.finalize_512()
}

/// Calcula el hash de una hoja de Merkle utilizando la separación de dominio canónica y estructurada.
#[inline]
pub fn hash_merkle_leaf(item: &[u8]) -> Hash512 {
    let mut hasher = Blake3XofHasher::new_with_domain(DOMAIN_MERKLE_LEAF);
    hasher.update(item);
    hasher.finalize_512()
}

/// Aplica un hash con etiqueta de dominio de separación b"ROTS-MERKLE-PROMOTED-NODE-V1"
/// a un nodo sin hermano en niveles impares del árbol de Merkle para evitar colisiones
/// de raíz entre árboles con distinto número de hojas.
#[inline]
pub fn combine_promoted_merkle_node(node: &Hash512) -> Hash512 {
    let mut hasher = Blake3XofHasher::new_with_domain(DOMAIN_MERKLE_PROMOTED);
    hasher.update(node.as_bytes());
    hasher.finalize_512()
}

/// Alias canónico para `combine_promoted_merkle_node`.
#[inline]
pub fn hash_promoted_merkle_node(node: &Hash512) -> Hash512 {
    combine_promoted_merkle_node(node)
}
