//! Entrada de transacción en la Mempool con metadatos de priorización y soporte para mempool a ciegas anti-MEV.

use std::collections::HashMap;
use fips203::ml_kem_1024;
use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_crypto_threshold::decryption::{DecryptionCombiner, DecryptionShare};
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
    /// Lista de Nullifiers post-cuánticos que consume esta transacción.
    pub spent_nullifiers: Vec<rots_crypto_zk::PqcNullifier>,
    /// Lista de índices de hojas del acumulador que consume esta transacción (VULN-15).
    pub spent_leaves: Vec<u64>,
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
            .filter(|i| !i.is_confidential() && !i.is_coinbase())
            .map(|i| i.previous_outpoint)
            .collect();

        let spent_nullifiers = transaction
            .inputs
            .iter()
            .filter_map(|i| i.nullifier)
            .collect();

        let spent_leaves = transaction
            .inputs
            .iter()
            .filter(|i| i.is_confidential())
            .filter_map(|i| i.merkle_branch.as_ref().map(|b| b.leaf_index))
            .collect();

        Self {
            transaction,
            tx_id,
            fee,
            size_bytes,
            fee_rate,
            received_timestamp,
            spent_outpoints,
            spent_nullifiers,
            spent_leaves,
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

    /// Deserializa un payload cifrado por umbral desde bytes con validación estricta.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ThresholdError> {
        let Some((&tag, rest)) = bytes.split_first() else {
            return Err(ThresholdError::Serialization(
                "EncryptedTxPayload vacío".into(),
            ));
        };
        let ct = ThresholdCiphertext::from_bytes(rest)?;
        match tag {
            0 => Ok(Self::Classic(ct)),
            1 => Ok(Self::Hybrid(ct)),
            other => Err(ThresholdError::Serialization(format!(
                "Etiqueta de EncryptedTxPayload desconocida: {other}"
            ))),
        }
    }

    /// Referencia al texto cifrado por umbral subyacente.
    pub fn inner(&self) -> &ThresholdCiphertext {
        match self {
            Self::Hybrid(ct) | Self::Classic(ct) => ct,
        }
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
    /// Crea una nueva entrada de mempool cifrada calculando su identificador a ciegas, tamaño total y tasa de comisión.
    pub fn new(
        payload: EncryptedTxPayload,
        declared_fee: Amount,
        declared_spent_outpoints: Vec<OutPoint>,
        received_timestamp: u64,
    ) -> Self {
        let serialized_payload = payload.to_bytes();
        let blind_id = hash512_with_domain(DOMAIN_BLIND_TX, &serialized_payload);

        let mut entry = Self {
            blind_id,
            payload,
            declared_fee,
            size_bytes: 1,
            fee_rate: 0,
            received_timestamp,
            declared_spent_outpoints,
            ownership_proofs: Vec::new(),
            decryption_shares: HashMap::new(),
        };
        entry.recompute_size_and_fee_rate();
        entry
    }

    /// Recalcula `size_bytes` incluyendo payload, outpoints declarados y `ownership_proofs` completos
    /// (cierra ataque OOM de ~50 MB invisibles en la mempool) y actualiza `fee_rate`.
    pub fn recompute_size_and_fee_rate(&mut self) {
        self.size_bytes = self.to_bytes().len().max(1);
        self.fee_rate = self.declared_fee.as_allianz() / (self.size_bytes as u128);
    }

    /// Adjunta las pruebas criptográficas de propiedad sobre los outpoints declarados (VULN-05)
    /// recalculando `size_bytes` y `fee_rate`.
    pub fn with_ownership_proofs(mut self, proofs: Vec<OutpointOwnershipProof>) -> Self {
        self.ownership_proofs = proofs;
        self.recompute_size_and_fee_rate();
        self
    }

    /// Agrega y verifica formalmente una cuota de descifrado con su prueba DLEQ Chaum-Pedersen.
    /// Retorna `true` si tras agregar la cuota se alcanzó el umbral requerido para descifrar.
    pub fn add_share(
        &mut self,
        share: DecryptionShare,
        key_set: &ThresholdKeySet,
    ) -> Result<bool, ThresholdError> {
        if key_set.get_encaps_key(share.participant_id).is_none() {
            return Err(ThresholdError::InvalidParticipantId(share.participant_id));
        }
        if !share.verify(self.payload.inner()) {
            return Err(ThresholdError::InvalidVssShare {
                participant_id: share.participant_id,
            });
        }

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
        _pqc_dk: Option<&ml_kem_1024::DecapsKey>,
    ) -> Result<Transaction, ThresholdError> {
        if self.decryption_shares.len() < key_set.threshold {
            return Err(ThresholdError::InsufficientShares {
                available: self.decryption_shares.len(),
                required: key_set.threshold,
            });
        }

        // Pasar TODAS las cuotas acumuladas (no truncar a threshold) para permitir verificación de consistencia de grado
        let shares: Vec<DecryptionShare> = self.decryption_shares.values().cloned().collect();

        let raw_tx_bytes = DecryptionCombiner::combine_and_decrypt(key_set, self.payload.inner(), &shares)?;

        let (tx, consumed) = Transaction::from_bytes_with_witness(&raw_tx_bytes).map_err(|e| {
            ThresholdError::Serialization(format!(
                "Error al deserializar transacción descifrada: {}",
                e
            ))
        })?;
        if consumed != raw_tx_bytes.len() {
            return Err(ThresholdError::Serialization(
                "Bytes residuales espurios tras la transacción descifrada".into(),
            ));
        }

        Ok(tx)
    }

    /// Serializa una entrada cifrada (sin cuotas parciales de descifrado) para propagación P2P.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        let payload_bytes = self.payload.to_bytes();
        buf.extend_from_slice(&(payload_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&payload_bytes);
        buf.extend_from_slice(&self.declared_fee.as_allianz().to_le_bytes());
        buf.extend_from_slice(&self.received_timestamp.to_le_bytes());
        buf.extend_from_slice(&(self.declared_spent_outpoints.len() as u32).to_le_bytes());
        for op in &self.declared_spent_outpoints {
            buf.extend_from_slice(op.tx_id.as_bytes());
            buf.extend_from_slice(&op.index.to_le_bytes());
        }
        buf.extend_from_slice(&(self.ownership_proofs.len() as u32).to_le_bytes());
        for p in &self.ownership_proofs {
            buf.extend_from_slice(p.outpoint.tx_id.as_bytes());
            buf.extend_from_slice(&p.outpoint.index.to_le_bytes());
            buf.extend_from_slice(&(p.public_key.len() as u32).to_le_bytes());
            buf.extend_from_slice(&p.public_key);
            buf.extend_from_slice(&(p.signature.len() as u32).to_le_bytes());
            buf.extend_from_slice(&p.signature);
        }
        buf
    }

    /// Deserializa de forma segura una entrada cifrada recalculando `blind_id`, `size_bytes` y `fee_rate`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ThresholdError> {
        const MAX_ENCRYPTED_ENTRY_BYTES: usize = 4 * 1024 * 1024;
        const MAX_DECLARED_OUTPOINTS: usize = 2_048;
        const MAX_PK_LEN: usize = 8_192;
        const MAX_SIG_LEN: usize = 16_384;

        if bytes.len() > MAX_ENCRYPTED_ENTRY_BYTES {
            return Err(ThresholdError::Serialization(
                "EncryptedMempoolEntry excede el tamaño máximo permitido (4 MiB)".into(),
            ));
        }
        if bytes.len() < 4 {
            return Err(ThresholdError::Serialization(
                "EncryptedMempoolEntry truncada".into(),
            ));
        }
        let mut offset = 0usize;
        let payload_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        offset += 4;
        let payload_end = offset
            .checked_add(payload_len)
            .ok_or_else(|| ThresholdError::Serialization("Overflow en payload_len".into()))?;
        if bytes.len() < payload_end {
            return Err(ThresholdError::Serialization(
                "Payload truncado en EncryptedMempoolEntry".into(),
            ));
        }
        let payload = EncryptedTxPayload::from_bytes(&bytes[offset..payload_end])?;
        offset = payload_end;

        let meta_end = offset
            .checked_add(16 + 8 + 4)
            .ok_or_else(|| ThresholdError::Serialization("Overflow en metadatos".into()))?;
        if bytes.len() < meta_end {
            return Err(ThresholdError::Serialization(
                "Metadatos truncados en EncryptedMempoolEntry".into(),
            ));
        }
        let declared_fee =
            Amount::from_allianz(u128::from_le_bytes(bytes[offset..offset + 16].try_into().unwrap()));
        offset += 16;
        let received_timestamp =
            u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        offset += 8;
        let op_count = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if op_count > MAX_DECLARED_OUTPOINTS {
            return Err(ThresholdError::Serialization(
                "Demasiados outpoints declarados en EncryptedMempoolEntry".into(),
            ));
        }
        let mut declared_spent_outpoints = Vec::with_capacity(op_count.min(256));
        for _ in 0..op_count {
            let end = offset
                .checked_add(68)
                .ok_or_else(|| ThresholdError::Serialization("Overflow en outpoint".into()))?;
            if bytes.len() < end {
                return Err(ThresholdError::Serialization(
                    "Outpoint truncado en EncryptedMempoolEntry".into(),
                ));
            }
            let tx_id = Hash512::try_from_slice(&bytes[offset..offset + 64])
                .map_err(|e| ThresholdError::Serialization(e.to_string()))?;
            let idx = u32::from_le_bytes(bytes[offset + 64..end].try_into().unwrap());
            offset = end;
            declared_spent_outpoints.push(OutPoint::new(tx_id, idx));
        }

        let proofs_hdr = offset
            .checked_add(4)
            .ok_or_else(|| ThresholdError::Serialization("Overflow en proofs_count".into()))?;
        if bytes.len() < proofs_hdr {
            return Err(ThresholdError::Serialization(
                "Conteo de pruebas truncado en EncryptedMempoolEntry".into(),
            ));
        }
        let proof_count =
            u32::from_le_bytes(bytes[offset..proofs_hdr].try_into().unwrap()) as usize;
        offset = proofs_hdr;
        if proof_count > MAX_DECLARED_OUTPOINTS {
            return Err(ThresholdError::Serialization(
                "Demasiadas ownership_proofs en EncryptedMempoolEntry".into(),
            ));
        }
        let mut ownership_proofs = Vec::with_capacity(proof_count.min(256));
        for _ in 0..proof_count {
            let head = offset
                .checked_add(68 + 4)
                .ok_or_else(|| ThresholdError::Serialization("Overflow en prueba".into()))?;
            if bytes.len() < head {
                return Err(ThresholdError::Serialization(
                    "Cabecera de ownership_proof truncada".into(),
                ));
            }
            let tx_id = Hash512::try_from_slice(&bytes[offset..offset + 64])
                .map_err(|e| ThresholdError::Serialization(e.to_string()))?;
            let idx = u32::from_le_bytes(bytes[offset + 64..offset + 68].try_into().unwrap());
            let pk_len =
                u32::from_le_bytes(bytes[offset + 68..head].try_into().unwrap()) as usize;
            offset = head;
            let pk_end = offset
                .checked_add(pk_len)
                .ok_or_else(|| ThresholdError::Serialization("Overflow en pk_len".into()))?;
            if pk_len > MAX_PK_LEN || bytes.len() < pk_end {
                return Err(ThresholdError::Serialization(
                    "public_key inválida o truncada en ownership_proof".into(),
                ));
            }
            let public_key = bytes[offset..pk_end].to_vec();
            offset = pk_end;

            let sig_hdr = offset
                .checked_add(4)
                .ok_or_else(|| ThresholdError::Serialization("Overflow en sig_len".into()))?;
            if bytes.len() < sig_hdr {
                return Err(ThresholdError::Serialization(
                    "sig_len truncado en ownership_proof".into(),
                ));
            }
            let sig_len =
                u32::from_le_bytes(bytes[offset..sig_hdr].try_into().unwrap()) as usize;
            offset = sig_hdr;
            let sig_end = offset
                .checked_add(sig_len)
                .ok_or_else(|| ThresholdError::Serialization("Overflow en sig".into()))?;
            if sig_len > MAX_SIG_LEN || bytes.len() < sig_end {
                return Err(ThresholdError::Serialization(
                    "signature inválida o truncada en ownership_proof".into(),
                ));
            }
            let signature = bytes[offset..sig_end].to_vec();
            offset = sig_end;
            ownership_proofs.push(OutpointOwnershipProof::new(
                OutPoint::new(tx_id, idx),
                public_key,
                signature,
            ));
        }

        if offset != bytes.len() {
            return Err(ThresholdError::Serialization(
                "Bytes residuales en EncryptedMempoolEntry".into(),
            ));
        }

        let entry = Self::new(
            payload,
            declared_fee,
            declared_spent_outpoints,
            received_timestamp,
        )
        .with_ownership_proofs(ownership_proofs);
        Ok(entry)
    }
}
