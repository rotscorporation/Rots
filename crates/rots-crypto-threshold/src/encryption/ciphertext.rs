//! Texto cifrado por umbral 100% post-cuántico (ML-KEM-1024 + Shamir F_p + BLAKE3-XOF AEAD).

use rots_crypto_hash::{hash512_with_domain, Hash512};

use crate::error::ThresholdError;

pub const AUTH_TAG_SIZE: usize = 16;
pub const DOMAIN_THRESHOLD_AAD: &[u8] = b"ROTS-THRESHOLD-AAD-V3";
const MAX_CIPHERTEXT_LEN: usize = 16 * 1024 * 1024;
const MAX_THRESHOLD_PARTICIPANTS: usize = 10_000;

/// Cuota encapsulada individualmente para un validador del comité usando ML-KEM-1024.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncapsulatedThresholdShare {
    pub participant_id: u32,
    /// Ciphertext ML-KEM-1024 (1568 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// Cuota `(share_value: 32B || salt: 32B)` cifrada simétricamente + MAC (80 bytes).
    pub encrypted_share: Vec<u8>,
}

/// Texto cifrado de transacción para la mempool a ciegas, sin ninguna curva elíptica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdCiphertext {
    /// Carga útil de la transacción cifrada con BLAKE3-XOF.
    pub ciphertext: Vec<u8>,
    /// Etiqueta MAC de autenticación AEAD de 16 bytes.
    pub auth_tag: [u8; AUTH_TAG_SIZE],
    /// Compromisos hash BLAKE3-512 por participante `(participant_id, commitment)`.
    pub share_commitments: Vec<(u32, Hash512)>,
    /// Cuotas Shamir encapsuladas por ML-KEM-1024 para cada participante.
    pub encapsulated_shares: Vec<EncapsulatedThresholdShare>,
    /// Hash del comité para vinculación de contexto.
    pub committee_hash: Hash512,
}

impl ThresholdCiphertext {
    /// Calcula el digest AAD criptográfico que autentica conjuntamente `committee_hash`,
    /// `share_commitments` y `encapsulated_shares` para prevenir toda maleabilidad de metadatos.
    pub fn compute_aad_digest(
        committee_hash: &Hash512,
        share_commitments: &[(u32, Hash512)],
        encapsulated_shares: &[EncapsulatedThresholdShare],
    ) -> Hash512 {
        let mut buf = Vec::new();
        buf.extend_from_slice(committee_hash.as_bytes());
        buf.extend_from_slice(&(share_commitments.len() as u32).to_le_bytes());
        for (id, h) in share_commitments {
            buf.extend_from_slice(&id.to_le_bytes());
            buf.extend_from_slice(h.as_bytes());
        }
        buf.extend_from_slice(&(encapsulated_shares.len() as u32).to_le_bytes());
        for s in encapsulated_shares {
            buf.extend_from_slice(&s.participant_id.to_le_bytes());
            buf.extend_from_slice(&(s.kem_ciphertext.len() as u32).to_le_bytes());
            buf.extend_from_slice(&s.kem_ciphertext);
            buf.extend_from_slice(&(s.encrypted_share.len() as u32).to_le_bytes());
            buf.extend_from_slice(&s.encrypted_share);
        }
        hash512_with_domain(DOMAIN_THRESHOLD_AAD, &buf)
    }

    pub fn aad_digest(&self) -> Hash512 {
        Self::compute_aad_digest(
            &self.committee_hash,
            &self.share_commitments,
            &self.encapsulated_shares,
        )
    }

    pub fn find_share_for_participant(
        &self,
        participant_id: u32,
    ) -> Option<&EncapsulatedThresholdShare> {
        self.encapsulated_shares
            .iter()
            .find(|s| s.participant_id == participant_id)
    }

    pub fn commitment_for(&self, participant_id: u32) -> Option<Hash512> {
        self.share_commitments
            .iter()
            .find(|(id, _)| *id == participant_id)
            .map(|(_, h)| *h)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(self.committee_hash.as_bytes());
        buf.extend_from_slice(&self.auth_tag);
        buf.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.ciphertext);
        buf.extend_from_slice(&(self.share_commitments.len() as u32).to_le_bytes());
        for (id, h) in &self.share_commitments {
            buf.extend_from_slice(&id.to_le_bytes());
            buf.extend_from_slice(h.as_bytes());
        }
        buf.extend_from_slice(&(self.encapsulated_shares.len() as u32).to_le_bytes());
        for s in &self.encapsulated_shares {
            buf.extend_from_slice(&s.participant_id.to_le_bytes());
            buf.extend_from_slice(&(s.kem_ciphertext.len() as u32).to_le_bytes());
            buf.extend_from_slice(&s.kem_ciphertext);
            buf.extend_from_slice(&(s.encrypted_share.len() as u32).to_le_bytes());
            buf.extend_from_slice(&s.encrypted_share);
        }
        buf
    }

    /// Deserializa de forma segura un `ThresholdCiphertext` verificando cotas y ausencia de bytes residuales.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ThresholdError> {
        if bytes.len() < 64 + AUTH_TAG_SIZE + 4 {
            return Err(ThresholdError::Serialization(
                "ThresholdCiphertext truncado".into(),
            ));
        }
        let mut offset = 0usize;
        let committee_hash = Hash512::try_from_slice(&bytes[offset..offset + 64])
            .map_err(|e| ThresholdError::Serialization(e.to_string()))?;
        offset += 64;

        let mut auth_tag = [0u8; AUTH_TAG_SIZE];
        auth_tag.copy_from_slice(&bytes[offset..offset + AUTH_TAG_SIZE]);
        offset += AUTH_TAG_SIZE;

        let ct_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        let ct_end = offset
            .checked_add(ct_len)
            .ok_or_else(|| ThresholdError::Serialization("Overflow en ct_len".into()))?;
        if ct_len > MAX_CIPHERTEXT_LEN || bytes.len() < ct_end {
            return Err(ThresholdError::Serialization(
                "Ciphertext excede límite o truncado".into(),
            ));
        }
        let ciphertext = bytes[offset..ct_end].to_vec();
        offset = ct_end;

        let comm_hdr = offset
            .checked_add(4)
            .ok_or_else(|| ThresholdError::Serialization("Overflow en share_commitments".into()))?;
        if bytes.len() < comm_hdr {
            return Err(ThresholdError::Serialization(
                "Conteo de share_commitments truncado".into(),
            ));
        }
        let comm_count = u32::from_le_bytes(bytes[offset..comm_hdr].try_into().unwrap()) as usize;
        offset = comm_hdr;
        if comm_count > MAX_THRESHOLD_PARTICIPANTS {
            return Err(ThresholdError::Serialization(
                "share_commitments excede límite".into(),
            ));
        }
        let mut share_commitments = Vec::with_capacity(comm_count.min(256));
        let mut seen_comm_ids = std::collections::HashSet::with_capacity(comm_count.min(256));
        for _ in 0..comm_count {
            let end = offset
                .checked_add(4 + 64)
                .ok_or_else(|| ThresholdError::Serialization("Overflow en commitment".into()))?;
            if bytes.len() < end {
                return Err(ThresholdError::Serialization(
                    "Entrada de share_commitments truncada".into(),
                ));
            }
            let id = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
            if id == 0 || !seen_comm_ids.insert(id) {
                return Err(ThresholdError::Serialization(
                    "participant_id inválido (0) o duplicado en share_commitments".into(),
                ));
            }
            let h = Hash512::try_from_slice(&bytes[offset + 4..end])
                .map_err(|e| ThresholdError::Serialization(e.to_string()))?;
            offset = end;
            share_commitments.push((id, h));
        }

        let enc_hdr = offset
            .checked_add(4)
            .ok_or_else(|| ThresholdError::Serialization("Overflow en encapsulated_shares".into()))?;
        if bytes.len() < enc_hdr {
            return Err(ThresholdError::Serialization(
                "Conteo de encapsulated_shares truncado".into(),
            ));
        }
        let enc_count = u32::from_le_bytes(bytes[offset..enc_hdr].try_into().unwrap()) as usize;
        offset = enc_hdr;
        if enc_count > MAX_THRESHOLD_PARTICIPANTS {
            return Err(ThresholdError::Serialization(
                "encapsulated_shares excede límite".into(),
            ));
        }
        let mut encapsulated_shares = Vec::with_capacity(enc_count.min(256));
        let mut seen_enc_ids = std::collections::HashSet::with_capacity(enc_count.min(256));
        for _ in 0..enc_count {
            let head = offset
                .checked_add(8)
                .ok_or_else(|| ThresholdError::Serialization("Overflow en share".into()))?;
            if bytes.len() < head {
                return Err(ThresholdError::Serialization(
                    "Cabecera de encapsulated_share truncada".into(),
                ));
            }
            let participant_id = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
            if participant_id == 0 || !seen_enc_ids.insert(participant_id) {
                return Err(ThresholdError::Serialization(
                    "participant_id inválido (0) o duplicado en encapsulated_shares".into(),
                ));
            }
            let kem_len =
                u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()) as usize;
            offset = head;
            let kem_end = offset
                .checked_add(kem_len)
                .ok_or_else(|| ThresholdError::Serialization("Overflow en kem_ciphertext".into()))?;
            if kem_len != 1568 || bytes.len() < kem_end {
                return Err(ThresholdError::Serialization(
                    "kem_ciphertext inválido o truncado".into(),
                ));
            }
            let kem_ciphertext = bytes[offset..kem_end].to_vec();
            offset = kem_end;

            let es_hdr = offset
                .checked_add(4)
                .ok_or_else(|| ThresholdError::Serialization("Overflow en encrypted_share".into()))?;
            if bytes.len() < es_hdr {
                return Err(ThresholdError::Serialization(
                    "Longitud de encrypted_share truncada".into(),
                ));
            }
            let es_len = u32::from_le_bytes(bytes[offset..es_hdr].try_into().unwrap()) as usize;
            offset = es_hdr;
            let es_end = offset
                .checked_add(es_len)
                .ok_or_else(|| ThresholdError::Serialization("Overflow en es_len".into()))?;
            if es_len != 64 + AUTH_TAG_SIZE || bytes.len() < es_end {
                return Err(ThresholdError::Serialization(
                    "encrypted_share inválido o truncado".into(),
                ));
            }
            let encrypted_share = bytes[offset..es_end].to_vec();
            offset = es_end;

            encapsulated_shares.push(EncapsulatedThresholdShare {
                participant_id,
                kem_ciphertext,
                encrypted_share,
            });
        }

        if offset != bytes.len() {
            return Err(ThresholdError::Serialization(
                "Bytes residuales en ThresholdCiphertext".into(),
            ));
        }

        if seen_comm_ids != seen_enc_ids {
            return Err(ThresholdError::Serialization(
                "Conjunto de participant_id inconsistente entre share_commitments y encapsulated_shares"
                    .into(),
            ));
        }

        Ok(Self {
            ciphertext,
            auth_tag,
            share_commitments,
            encapsulated_shares,
            committee_hash,
        })
    }
}
