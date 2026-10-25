//! Salida de transacción (TxOutput).

use core::fmt;
use rots_crypto_hash::Hash512;
use rots_crypto_zk::{PedersenCommitment, RangeProof};
use rots_types::Amount;

/// Salida que crea un nuevo UTXO bloqueado para el poseedor de la clave pública cuyo hash coincide.
///
/// Soporta tanto salidas tradicionales explícitas (Amount público) como salidas confidenciales
/// protegidas criptográficamente mediante compromisos de Pedersen y pruebas de rango Zero-Knowledge.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TxOutput {
    /// Monto transferido en unidades atómicas (Amount::ZERO en salidas confidenciales).
    pub amount: Amount,
    /// Hash512 de la clave pública del destinatario (dirección segura post-cuántica).
    pub recipient_pubkey_hash: Hash512,
    /// Compromiso de Pedersen opcional para ocultar el monto en transacciones confidenciales.
    pub commitment: Option<PedersenCommitment>,
    /// Prueba de rango Zero-Knowledge que garantiza que el monto oculto es no-negativo (sin inflación).
    pub range_proof: Option<RangeProof>,
}

impl TxOutput {
    /// Crea una nueva salida de transacción pública tradicional (monto explícito).
    pub const fn new(amount: Amount, recipient_pubkey_hash: Hash512) -> Self {
        Self {
            amount,
            recipient_pubkey_hash,
            commitment: None,
            range_proof: None,
        }
    }

    /// Crea una nueva salida confidencial con monto oculto mediante compromiso de Pedersen y prueba de rango.
    pub fn new_confidential(
        recipient_pubkey_hash: Hash512,
        commitment: PedersenCommitment,
        range_proof: RangeProof,
    ) -> Self {
        Self {
            amount: Amount::ZERO,
            recipient_pubkey_hash,
            commitment: Some(commitment),
            range_proof: Some(range_proof),
        }
    }

    /// Determina si la salida es confidencial (oculta el monto).
    pub fn is_confidential(&self) -> bool {
        self.commitment.is_some()
    }

    /// Comprueba si el monto asignado a esta salida es válido (mayor a cero en públicas o con prueba de rango en confidenciales).
    pub fn is_valid_amount(&self) -> bool {
        if self.is_confidential() {
            self.range_proof.is_some()
        } else {
            !self.amount.is_zero()
        }
    }
}

impl fmt::Display for TxOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_confidential() {
            write!(f, "ConfidentialOutput(zk -> {})", self.recipient_pubkey_hash)
        } else {
            write!(f, "Output({} -> {})", self.amount, self.recipient_pubkey_hash)
        }
    }
}
