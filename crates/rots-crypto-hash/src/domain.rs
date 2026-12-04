//! Etiquetas de separación de dominio (Domain Separation) para evitar colisiones y ataques entre tipos.

/// Prefijo de dominio para hojas en el árbol de Merkle (evita ataques de segunda preimagen).
pub const MERKLE_LEAF_PREFIX: u8 = 0x00;

/// Prefijo de dominio para nodos internos en el árbol de Merkle.
pub const MERKLE_NODE_PREFIX: u8 = 0x01;

/// Etiqueta canónica de dominio para hojas del árbol de Merkle.
pub const DOMAIN_MERKLE_LEAF: &[u8] = b"ROTS-MERKLE-LEAF-V1";

/// Etiqueta canónica de dominio para nodos internos del árbol de Merkle.
pub const DOMAIN_MERKLE_NODE: &[u8] = b"ROTS-MERKLE-NODE-V1";

/// Etiqueta canónica de dominio para nodos impares promovidos en el árbol de Merkle.
pub const DOMAIN_MERKLE_PROMOTED: &[u8] = b"ROTS-MERKLE-PROMOTED-NODE-V1";

/// Etiqueta canónica para hash de cabeceras de bloque.
pub const DOMAIN_BLOCK_HEADER: &[u8] = b"ROTS-BLOCK-HEADER-V1";

/// Etiqueta canónica para hash de transacciones.
pub const DOMAIN_TRANSACTION: &[u8] = b"ROTS-TX-V1";

/// Etiqueta canónica para compromisos de estado (State Roots).
pub const DOMAIN_STATE_COMMITMENT: &[u8] = b"ROTS-STATE-COMMITMENT-V1";

/// Etiqueta canónica para paquetes de la mempool cifrada.
pub const DOMAIN_MEMPOOL_CIPHERTEXT: &[u8] = b"ROTS-MEMPOOL-CIPHERTEXT-V1";
