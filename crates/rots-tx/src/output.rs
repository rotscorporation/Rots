//! Salida de transacción (TxOutput).

use core::fmt;
use rots_crypto_hash::Hash512;
use rots_crypto_zk::{PedersenCommitment, RangeProof};
use rots_types::Amount;

/// Salida que crea un nuevo UTXO bloqueado para el poseedor de la clave pública cuyo hash coincide.
///
/// Soporta salidas públicas tradicionales, salidas confidenciales clásicas y salidas
/// confidenciales post-cuánticas protegidas por ML-KEM-1024 (FIPS 203) y BLAKE3-512.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TxOutput {
    /// Monto transferido en unidades atómicas (Amount::ZERO en salidas confidenciales).
    pub amount: Amount,
    /// Hash512 de la clave pública del destinatario (dirección segura post-cuántica).
    pub recipient_pubkey_hash: Hash512,
    /// Compromiso de Pedersen opcional para ocultar el monto en transacciones confidenciales clásicas.
    pub commitment: Option<PedersenCommitment>,
    /// Prueba de rango Zero-Knowledge que garantiza que el monto oculto es no-negativo (sin inflación).
    pub range_proof: Option<RangeProof>,
    /// Texto cifrado ML-KEM-1024 (1568 bytes) para salida stealth post-cuántica.
    pub kem_ciphertext: Option<Vec<u8>>,
    /// Compromiso post-cuántico BLAKE3-512 de la salida.
    pub pqc_commitment: Option<Hash512>,
    /// Carga útil cifrada simétricamente (80 bytes: monto, factor de cegado rho y MAC tag).
    pub encrypted_payload: Option<Vec<u8>>,
}

impl TxOutput {
    /// Crea una nueva salida de transacción pública tradicional (monto explícito).
    pub const fn new(amount: Amount, recipient_pubkey_hash: Hash512) -> Self {
        Self {
            amount,
            recipient_pubkey_hash,
            commitment: None,
            range_proof: None,
            kem_ciphertext: None,
            pqc_commitment: None,
            encrypted_payload: None,
        }
    }

    /// Crea una nueva salida confidencial clásica con monto oculto mediante compromiso de Pedersen.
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
            kem_ciphertext: None,
            pqc_commitment: None,
            encrypted_payload: None,
        }
    }

    /// Crea una nueva salida confidencial post-cuántica (PQC Stealth Output).
    pub fn new_pqc_confidential(
        kem_ciphertext: Vec<u8>,
        pqc_commitment: Hash512,
        encrypted_payload: Vec<u8>,
        recipient_pubkey_hash: Hash512,
    ) -> Self {
        Self {
            amount: Amount::ZERO,
            recipient_pubkey_hash,
            commitment: None,
            range_proof: None,
            kem_ciphertext: Some(kem_ciphertext),
            pqc_commitment: Some(pqc_commitment),
            encrypted_payload: Some(encrypted_payload),
        }
    }

    /// Crea una nueva salida confidencial post-cuántica con doble vinculación (Pedersen + RangeProof + PQC Stealth).
    pub fn new_pqc_dual_binding(
        kem_ciphertext: Vec<u8>,
        pqc_commitment: Hash512,
        encrypted_payload: Vec<u8>,
        recipient_pubkey_hash: Hash512,
        commitment: PedersenCommitment,
        range_proof: RangeProof,
    ) -> Self {
        Self {
            amount: Amount::ZERO,
            recipient_pubkey_hash,
            commitment: Some(commitment),
            range_proof: Some(range_proof),
            kem_ciphertext: Some(kem_ciphertext),
            pqc_commitment: Some(pqc_commitment),
            encrypted_payload: Some(encrypted_payload),
        }
    }

    /// Crea una salida confidencial **batcheada** (estilo Starknet / Fase 4): omite el `RangeProof`
    /// individual (~802 KB ahorrados por salida) porque la transacción prueba el rango de 128 bits
    /// y la apertura Poseidon2 de todas las salidas en una única prueba `ConfidentialTxAir` (`excess_signature`).
    pub fn new_confidential_batched(
        recipient_pubkey_hash: Hash512,
        commitment: PedersenCommitment,
    ) -> Self {
        Self {
            amount: Amount::ZERO,
            recipient_pubkey_hash,
            commitment: Some(commitment),
            range_proof: None,
            kem_ciphertext: None,
            pqc_commitment: None,
            encrypted_payload: None,
        }
    }

    /// Crea una salida confidencial PQC dual-binding **batcheada** (sin `RangeProof` individual por salida;
    /// cubierta por la prueba STARK unificada `ConfidentialTxAir` de la transacción).
    pub fn new_pqc_dual_binding_batched(
        recipient_pubkey_hash: Hash512,
        commitment: PedersenCommitment,
        kem_ciphertext: Vec<u8>,
        pqc_commitment: Hash512,
        encrypted_payload: Vec<u8>,
    ) -> Self {
        Self {
            amount: Amount::ZERO,
            recipient_pubkey_hash,
            commitment: Some(commitment),
            range_proof: None,
            kem_ciphertext: Some(kem_ciphertext),
            pqc_commitment: Some(pqc_commitment),
            encrypted_payload: Some(encrypted_payload),
        }
    }

    /// Adjunta un compromiso homomórfico de Pedersen y su prueba de rango RangeProof a la salida.
    pub fn with_pedersen_commitment(
        mut self,
        commitment: PedersenCommitment,
        range_proof: RangeProof,
    ) -> Self {
        self.commitment = Some(commitment);
        self.range_proof = Some(range_proof);
        self
    }

    /// Determina si la salida es confidencial (oculta el monto).
    pub fn is_confidential(&self) -> bool {
        self.commitment.is_some() || self.is_pqc_confidential()
    }

    /// Determina si la salida es confidencial post-cuántica (PQC Stealth Output).
    pub fn is_pqc_confidential(&self) -> bool {
        self.kem_ciphertext.is_some() && self.pqc_commitment.is_some()
    }

    /// Comprueba si el monto asignado a esta salida es válido (mayor a cero en públicas o con prueba/payload en confidenciales).
    pub fn is_valid_amount(&self) -> bool {
        self.is_valid_amount_with_batched_proof(false)
    }

    /// Variante con contexto de transacción: cuando `has_batched_excess_stark == true`, el rango de 128 bits
    /// y la apertura Poseidon2 de todas las salidas confidenciales se prueban en el circuito unificado
    /// `ConfidentialTxAir` (`excess_signature`), por lo que `range_proof: None` es válido y ahorra ~802 KB/salida.
    pub fn is_valid_amount_with_batched_proof(&self, has_batched_excess_stark: bool) -> bool {
        // Prohibir estados parciales inconsistentes en campos opcionales ZK/PQC
        if self.range_proof.is_some() && self.commitment.is_none() {
            return false;
        }
        // Si la salida usa campos stealth PQC (kem_ciphertext, pqc_commitment o encrypted_payload),
        // debe portar la terna completa y con longitudes criptográficas exactas (1568 B KEM, 80 B payload).
        // Esto elimina salidas híbridas ambiguas que generaban doble registro entre entries y commitment_tree.
        let any_pqc = self.kem_ciphertext.is_some()
            || self.pqc_commitment.is_some()
            || self.encrypted_payload.is_some();
        if any_pqc {
            let (Some(ref kem), Some(_), Some(ref payload)) = (
                &self.kem_ciphertext,
                &self.pqc_commitment,
                &self.encrypted_payload,
            ) else {
                return false;
            };
            if kem.len() != 1568 || payload.len() != 80 {
                return false;
            }
        }

        if self.is_confidential() {
            // VULN-UTXO-05: Invariante estricta: si es confidencial, amount DEBE ser Amount::ZERO
            if !self.amount.is_zero() {
                return false;
            }
            // Si porta compromiso de Pedersen sin STARK unificado de transacción, debe tener RangeProof individual
            if self.commitment.is_some() && self.range_proof.is_none() && !has_batched_excess_stark {
                return false;
            }
            if self.is_pqc_confidential() {
                self.encrypted_payload.is_some()
            } else {
                self.range_proof.is_some() || (has_batched_excess_stark && self.commitment.is_some())
            }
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
