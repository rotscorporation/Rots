//! Subsistema del Árbol Acumulador de Compromisos Post-Cuántico.

pub mod tree;

pub use tree::{
    hash_accumulator_node, CommitmentTree, MerkleBranch, Poseidon2CommitmentTree,
    ACCUMULATOR_TREE_DEPTH, DOMAIN_ACCUMULATOR_EMPTY, DOMAIN_ACCUMULATOR_NODE, MAX_CACHED_ROOTS,
};
