//! Estructuras elementales para nodos y rutas de prueba en árboles de Merkle.

use crate::hash512::Hash512;

/// Dirección del hermano (sibling) en una ruta de inclusión Merkle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// El hermano está situado a la izquierda del nodo en evaluación.
    Left,
    /// El hermano está situado a la derecha del nodo en evaluación.
    Right,
    /// El nodo no tiene hermano en este nivel y es promovido mediante hash de dominio.
    Promoted,
}

/// Un paso individual en el camino hacia la raíz de Merkle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofStep {
    pub direction: Direction,
    pub sibling_hash: Hash512,
}
