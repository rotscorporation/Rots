//! Entrada de transacción (TxInput).

use crate::outpoint::OutPoint;

/// Entrada que gasta un UTXO previo mediante autorización criptográfica post-cuántica.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TxInput {
    /// Referencia al outpoint que se pretende gastar.
    pub previous_outpoint: OutPoint,
    /// Firma digital post-cuántica (ML-DSA-87, Falcon-1024 o Híbrida).
    pub signature: Vec<u8>,
    /// Clave pública post-cuántica correspondiente al firmante.
    pub public_key: Vec<u8>,
    /// Número de secuencia para ordenación o RBF (por defecto u32::MAX).
    pub sequence: u32,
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
        }
    }

    /// Construye una entrada nula para transacciones Coinbase.
    pub fn new_coinbase(extra_nonce: &[u8]) -> Self {
        Self {
            previous_outpoint: OutPoint::null(),
            signature: extra_nonce.to_vec(),
            public_key: Vec::new(),
            sequence: Self::DEFAULT_SEQUENCE,
        }
    }

    /// Comprueba si esta entrada es de tipo Coinbase.
    pub fn is_coinbase(&self) -> bool {
        self.previous_outpoint.is_null()
    }
}
