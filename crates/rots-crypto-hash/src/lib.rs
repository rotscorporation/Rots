//! Crate rots-crypto-hash: Primitivas de hashing militar y árboles Merkle basados en BLAKE3-512.

pub mod domain;
pub mod error;
pub mod hash256;
pub mod hash512;
pub mod hasher;
pub mod merkle;

pub use domain::{
    DOMAIN_BLOCK_HEADER, DOMAIN_MEMPOOL_CIPHERTEXT, DOMAIN_MERKLE_LEAF, DOMAIN_MERKLE_NODE,
    DOMAIN_STATE_COMMITMENT, DOMAIN_TRANSACTION, MERKLE_LEAF_PREFIX, MERKLE_NODE_PREFIX,
};
pub use error::CryptoHashError;
pub use hash256::Hash256;
pub use hash512::Hash512;
pub use hasher::{
    combine_merkle_nodes, hash256, hash256_with_domain, hash512, hash512_with_domain,
    hash_merkle_leaf, Blake3XofHasher,
};
pub use merkle::{Direction, MerkleProof, MerkleTree512, ProofStep};
