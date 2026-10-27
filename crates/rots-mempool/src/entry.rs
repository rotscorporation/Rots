//! Entrada de transacción en la Mempool con metadatos de priorización y soporte para mempool a ciegas anti-MEV.

use std::collections::HashMap;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use fips203::ml_kem_1024;
use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_crypto_threshold::decryption::{
    DecryptionCombiner, DecryptionShare, PqcHybridDecryptionCombiner,
};
use rots_crypto_threshold::dkg::ThresholdKeySet;
use rots_crypto_threshold::encryption::{PqcHybridThresholdCiphertext, ThresholdCiphertext};
use rots_crypto_threshold::error::ThresholdError;
use rots_tx::{OutPoint, Transaction};
use rots_types::Amount;

/// Dominio de hashing para el identificador a ciegas de una transacción cifrada.
pub const DOMAIN_BLIND_TX: &[u8] = b"ROTS-BLIND-TX-ID-V1";

/// Registro de una transacción en espera dentro de la mempool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MempoolEntry {
    /// Transacción canónica completa.
    pub transaction: Transaction,
    /// Identificador canónico de la transacción (Hash512).
    pub tx_id: Hash512,
    /// Comisión total calculada que cede esta transacción.
    pub fee: Amount,
    /// Tamaño serializado en bytes.
    pub size_bytes: usize,
    /// Tasa de comisión: unidades Allianz por byte (`fee / size_bytes`).
    pub fee_rate: u128,
    /// Timestamp Unix en segundos en que fue recibida por el nodo.
    pub received_timestamp: u64,
    /// Lista de outpoints que consume esta transacción.
    pub spent_outpoints: Vec<OutPoint>,
}

impl MempoolEntry {
    /// Crea una nueva entrada de mempool calculando automáticamente su tamaño y tasa de comisión.
    pub fn new(transaction: Transaction, fee: Amount, received_timestamp: u64) -> Self {
        let tx_id = transaction.tx_id();
        let size_bytes = transaction.size_bytes().max(1);
        let fee_rate = fee.as_allianz() / (size_bytes as u128);

        let spent_outpoints = transaction
            .inputs
            .iter()
            .map(|i| i.previous_outpoint)
            .collect();

        Self {
            transaction,
            tx_id,
            fee,
            size_bytes,
            fee_rate,
            received_timestamp,
            spent_outpoints,
        }
    }
}

/// Payload cifrado por umbral admitido en la mempool a ciegas anti-MEV.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncryptedTxPayload {
    /// Cifrado híbrido post-cuántico (ML-KEM-1024 + Ristretto255 ElGamal). Recomendado para inmunidad cuántica IND-CCA2.
    Hybrid(PqcHybridThresholdCiphertext),
    /// Cifrado por umbral clásico (Ristretto255 ElGamal).
    Classic(ThresholdCiphertext),
}

impl EncryptedTxPayload {
    /// Serializa el payload cifrado a bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Hybrid(ct) => {
                let mut buf = vec![1u8];
                buf.extend_from_slice(&ct.to_bytes());
                buf
            }
            Self::Classic(ct) => {
                let mut buf = vec![0u8];
                buf.extend_from_slice(&ct.to_bytes());
                buf
            }
        }
    }

    /// Clave pública efímera Ristretto255 comprimida (32 bytes).
    pub fn ephemeral_pubkey(&self) -> [u8; 32] {
        match self {
            Self::Hybrid(ct) => ct.ephemeral_pubkey,
            Self::Classic(ct) => ct.ephemeral_pubkey,
        }
    }

    /// Descomprime el punto efímero Ristretto255.
    pub fn ephemeral_point(&self) -> Result<RistrettoPoint, ThresholdError> {
        CompressedRistretto(self.ephemeral_pubkey())
            .decompress()
            .ok_or(ThresholdError::InvalidCurvePoint)
    }

    /// Tamaño en bytes del texto cifrado.
    pub fn len(&self) -> usize {
        match self {
            Self::Hybrid(ct) => ct.to_bytes().len() + 1,
            Self::Classic(ct) => ct.to_bytes().len() + 1,
        }
    }

    /// Comprueba si el payload está vacío.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Registro de una transacción cifrada en espera dentro de la mempool a ciegas anti-MEV.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedMempoolEntry {
    /// Identificador a ciegas de la transacción (Hash512 derivado del texto cifrado).
    pub blind_id: Hash512,
    /// Carga útil cifrada por umbral.
    pub payload: EncryptedTxPayload,
    /// Comisión declarada por el emisor para priorización.
    pub declared_fee: Amount,
    /// Tamaño serializado en bytes.
    pub size_bytes: usize,
    /// Tasa de comisión: unidades Allianz por byte (`declared_fee / size_bytes`).
    pub fee_rate: u128,
    /// Timestamp Unix en segundos en que fue recibida por el nodo.
    pub received_timestamp: u64,
    /// Lista de outpoints declarados para detección temprana de conflictos de doble gasto.
    pub declared_spent_outpoints: Vec<OutPoint>,
    /// Pruebas criptográficas de propiedad sobre los outpoints declarados para prevenir secuestros de UTXOs ajenos (VULN-05).
    pub ownership_proofs: Vec<OutpointOwnershipProof>,
    /// Cuotas parciales de descifrado reunidas de los validadores, indexadas por participant_id.
    pub decryption_shares: HashMap<u32, DecryptionShare>,
}

/// Prueba criptográfica de propiedad sobre un outpoint declarado en una transacción cifrada (VULN-05).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutpointOwnershipProof {
    /// Outpoint cuya titularidad se demuestra.
    pub outpoint: OutPoint,
    /// Clave pública PQC correspondiente al hash de dirección del UTXO.
    pub public_key: Vec<u8>,
    /// Firma criptográfica PQC generada sobre el `blind_id` de la transacción cifrada.
    pub signature: Vec<u8>,
}

impl OutpointOwnershipProof {
    pub fn new(outpoint: OutPoint, public_key: Vec<u8>, signature: Vec<u8>) -> Self {
        Self {
            outpoint,
            public_key,
            signature,
        }
    }
}

impl EncryptedMempoolEntry {
    /// Crea una nueva entrada de mempool cifrada calculando su identificador a ciegas y tasa de comisión.
    pub fn new(
        payload: EncryptedTxPayload,
        declared_fee: Amount,
        declared_spent_outpoints: Vec<OutPoint>,
        received_timestamp: u64,
    ) -> Self {
        let serialized = payload.to_bytes();
        let blind_id = hash512_with_domain(DOMAIN_BLIND_TX, &serialized);
        let size_bytes = serialized.len().max(1);
        let fee_rate = declared_fee.as_allianz() / (size_bytes as u128);

        Self {
            blind_id,
            payload,
            declared_fee,
            size_bytes,
            fee_rate,
            received_timestamp,
            declared_spent_outpoints,
            ownership_proofs: Vec::new(),
            decryption_shares: HashMap::new(),
        }
    }

    /// Adjunta las pruebas criptográficas de propiedad sobre los outpoints declarados (VULN-05).
    pub fn with_ownership_proofs(mut self, proofs: Vec<OutpointOwnershipProof>) -> Self {
        self.ownership_proofs = proofs;
        self
    }

    /// Agrega y verifica formalmente una cuota de descifrado con su prueba DLEQ Chaum-Pedersen.
    /// Retorna `true` si tras agregar la cuota se alcanzó el umbral requerido para descifrar.
    pub fn add_share(
        &mut self,
        share: DecryptionShare,
        key_set: &ThresholdKeySet,
    ) -> Result<bool, ThresholdError> {
        let pub_share = key_set
            .get_public_share(share.participant_id)
            .ok_or(ThresholdError::InvalidParticipantId(share.participant_id))?;

        let ephemeral_point = self.payload.ephemeral_point()?;
        share.verify(&pub_share, &ephemeral_point)?;

        self.decryption_shares.insert(share.participant_id, share);
        Ok(self.decryption_shares.len() >= key_set.threshold)
    }

    /// Comprueba si se ha reunido el quórum de cuotas de descifrado requerido por el umbral.
    pub fn has_threshold_shares(&self, threshold: usize) -> bool {
        self.decryption_shares.len() >= threshold
    }

    /// Intenta descifrar la transacción combinando las cuotas de descifrado acumuladas.
    pub fn try_decrypt(
        &self,
        key_set: &ThresholdKeySet,
        pqc_dk: Option<&ml_kem_1024::DecapsKey>,
    ) -> Result<Transaction, ThresholdError> {
        if self.decryption_shares.len() < key_set.threshold {
            return Err(ThresholdError::InsufficientShares {
                available: self.decryption_shares.len(),
                required: key_set.threshold,
            });
        }

        let shares: Vec<DecryptionShare> = self
            .decryption_shares
            .values()
            .take(key_set.threshold)
            .cloned()
            .collect();

        let raw_tx_bytes = match &self.payload {
            EncryptedTxPayload::Classic(ct) => {
                DecryptionCombiner::combine_and_decrypt(key_set, ct, &shares)?
            }
            EncryptedTxPayload::Hybrid(ct) => {
                let dk = pqc_dk.ok_or_else(|| {
                    ThresholdError::Serialization(
                        "Clave de decapsulación PQC requerida para descifrado híbrido".into(),
                    )
                })?;
                PqcHybridDecryptionCombiner::combine_and_decrypt(key_set, ct, &shares, dk)?
            }
        };

        let (tx, _) = Transaction::from_bytes_with_witness(&raw_tx_bytes).map_err(|e| {
            ThresholdError::Serialization(format!(
                "Error al deserializar transacción descifrada: {}",
                e
            ))
        })?;

        Ok(tx)
    }
}
