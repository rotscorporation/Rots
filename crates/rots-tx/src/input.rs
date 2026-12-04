//! Entrada de transacción (TxInput).

use rots_crypto_hash::Hash512;
use rots_crypto_zk::{MerkleBranch, PqcNullifier};
use crate::outpoint::OutPoint;

/// Entrada que gasta un UTXO previo mediante autorización criptográfica post-cuántica.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TxInput {
    /// Referencia al outpoint que se pretende gastar (nulo en insumos confidenciales o coinbase).
    pub previous_outpoint: OutPoint,
    /// Firma digital post-cuántica (ML-DSA-87, Falcon-1024 o Híbrida).
    pub signature: Vec<u8>,
    /// Clave pública post-cuántica correspondiente al firmante.
    pub public_key: Vec<u8>,
    /// Número de secuencia para ordenación o RBF (por defecto u32::MAX).
    pub sequence: u32,
    /// Nullifier post-cuántico BLAKE3 opcional para gastos confidenciales anónimos.
    pub nullifier: Option<PqcNullifier>,
    /// Raíz de ancla del acumulador de compromisos para gastos confidenciales.
    pub anchor_root: Option<Hash512>,
    /// Rama de autenticación de Merkle en el acumulador global.
    pub merkle_branch: Option<MerkleBranch>,
    /// Apertura unidireccional stealth `(key_tag, output_index)` para demostrar propiedad de
    /// `one_time_key = H(key_tag || public_key || output_index)` sin revelar `shared_secret` ni monto.
    pub stealth_opening: Option<([u8; 32], u32)>,
}

impl TxInput {
    pub const DEFAULT_SEQUENCE: u32 = u32::MAX;

    /// Construye una nueva entrada estándar.
    pub fn new(previous_outpoint: OutPoint, signature: Vec<u8>, public_key: Vec<u8>) -> Self {
        Self {
            previous_outpoint,
            signature,
            public_key,
            sequence: Self::DEFAULT_SEQUENCE,
            nullifier: None,
            anchor_root: None,
            merkle_branch: None,
            stealth_opening: None,
        }
    }

    /// Construye una nueva entrada confidencial anónima post-cuántica con Nullifier (propiedad directa por `hash512(pk)`).
    pub fn new_pqc_confidential(
        anchor_root: Hash512,
        nullifier: PqcNullifier,
        merkle_branch: MerkleBranch,
        signature: Vec<u8>,
        public_key: Vec<u8>,
    ) -> Self {
        Self {
            previous_outpoint: OutPoint::null(),
            signature,
            public_key,
            sequence: Self::DEFAULT_SEQUENCE,
            nullifier: Some(nullifier),
            anchor_root: Some(anchor_root),
            merkle_branch: Some(merkle_branch),
            stealth_opening: None,
        }
    }

    /// Construye una entrada confidencial post-cuántica con apertura de dirección stealth `(key_tag, output_index)`.
    pub fn new_pqc_confidential_stealth(
        anchor_root: Hash512,
        nullifier: PqcNullifier,
        merkle_branch: MerkleBranch,
        signature: Vec<u8>,
        public_key: Vec<u8>,
        key_tag: [u8; 32],
        output_index: u32,
    ) -> Self {
        Self {
            previous_outpoint: OutPoint::null(),
            signature,
            public_key,
            sequence: Self::DEFAULT_SEQUENCE,
            nullifier: Some(nullifier),
            anchor_root: Some(anchor_root),
            merkle_branch: Some(merkle_branch),
            stealth_opening: Some((key_tag, output_index)),
        }
    }

    /// Adjunta la apertura stealth `(key_tag, output_index)` a una entrada confidencial.
    pub fn with_stealth_opening(mut self, key_tag: [u8; 32], output_index: u32) -> Self {
        self.stealth_opening = Some((key_tag, output_index));
        self
    }

    /// Construye una entrada nula para transacciones Coinbase.
    pub fn new_coinbase(extra_nonce: &[u8]) -> Self {
        Self {
            previous_outpoint: OutPoint::null(),
            signature: extra_nonce.to_vec(),
            public_key: Vec::new(),
            sequence: Self::DEFAULT_SEQUENCE,
            nullifier: None,
            anchor_root: None,
            merkle_branch: None,
            stealth_opening: None,
        }
    }

    /// Comprueba si esta entrada es de tipo Coinbase.
    pub fn is_coinbase(&self) -> bool {
        self.previous_outpoint.is_null() && self.nullifier.is_none()
    }

    /// Comprueba si esta entrada es de tipo confidencial anónima post-cuántica.
    pub fn is_confidential(&self) -> bool {
        self.nullifier.is_some()
    }
}
