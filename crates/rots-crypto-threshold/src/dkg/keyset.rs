//! Conjunto de claves públicas post-cuánticas (ML-KEM-1024) del comité de umbral.

use std::collections::HashSet;

use fips203::ml_kem_1024;
use fips203::traits::{KeyGen, SerDes};
use rand_core::{CryptoRng, RngCore};
use rots_crypto_hash::{hash512_with_domain, Hash512};

use crate::dkg::share::PrivateShare;
use crate::error::ThresholdError;

pub const DOMAIN_THRESHOLD_COMMITTEE: &[u8] = b"ROTS-THRESHOLD-COMMITTEE-V2";

/// Conjunto de claves públicas del comité BFT para cifrado por umbral 100% post-cuántico.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdKeySet {
    pub threshold: usize,
    pub total_participants: usize,
    /// Claves públicas ML-KEM-1024 (`1568 bytes`) de cada participante `(participant_id, ek_bytes)`.
    pub pqc_encaps_keys: Vec<(u32, Vec<u8>)>,
    /// Hash del comité para vinculación criptográfica.
    pub committee_hash: Hash512,
}

impl ThresholdKeySet {
    /// Construye un `ThresholdKeySet` canónico a partir de las claves públicas ML-KEM-1024
    /// recolectadas por los participantes (p. ej. tras DKG distribuido o carga persistida).
    pub fn from_public_keys(
        threshold: usize,
        mut pqc_encaps_keys: Vec<(u32, Vec<u8>)>,
    ) -> Result<Self, ThresholdError> {
        let total_participants = pqc_encaps_keys.len();
        if threshold == 0 || total_participants == 0 || threshold > total_participants {
            return Err(ThresholdError::InvalidThreshold {
                threshold,
                total: total_participants,
            });
        }

        pqc_encaps_keys.sort_unstable_by_key(|(id, _)| *id);

        let mut seen = HashSet::with_capacity(total_participants);
        let mut hash_buf = Vec::new();
        hash_buf.extend_from_slice(&(threshold as u32).to_le_bytes());
        hash_buf.extend_from_slice(&(total_participants as u32).to_le_bytes());

        for (id, ek_bytes) in &pqc_encaps_keys {
            if *id == 0 || !seen.insert(*id) {
                return Err(ThresholdError::InvalidParticipantId(*id));
            }
            let ek_arr: [u8; 1568] = ek_bytes.as_slice().try_into().map_err(|_| {
                ThresholdError::Serialization(
                    "Longitud inválida de clave pública ML-KEM-1024 (esperado 1568B)".into(),
                )
            })?;
            ml_kem_1024::EncapsKey::try_from_bytes(ek_arr).map_err(|e| {
                ThresholdError::Serialization(format!("Clave ML-KEM-1024 inválida: {e:?}"))
            })?;
            hash_buf.extend_from_slice(&id.to_le_bytes());
            hash_buf.extend_from_slice(ek_bytes);
        }

        let committee_hash = hash512_with_domain(DOMAIN_THRESHOLD_COMMITTEE, &hash_buf);

        Ok(Self {
            threshold,
            total_participants,
            pqc_encaps_keys,
            committee_hash,
        })
    }

    /// Genera un conjunto de claves ML-KEM-1024 de umbral `(t, n)` para pruebas o bootstrap controlado.
    /// Para despliegues descentralizados sin dealer confiable, utilice `DkgParticipant`.
    pub fn generate<R: RngCore + CryptoRng>(
        threshold: usize,
        total_participants: usize,
        rng: &mut R,
    ) -> Result<(Self, Vec<PrivateShare>), ThresholdError> {
        if threshold == 0 || total_participants == 0 || threshold > total_participants {
            return Err(ThresholdError::InvalidThreshold {
                threshold,
                total: total_participants,
            });
        }

        let mut pqc_encaps_keys = Vec::with_capacity(total_participants);
        let mut private_shares = Vec::with_capacity(total_participants);

        for i in 1..=(total_participants as u32) {
            let (ek, dk) = ml_kem_1024::KG::try_keygen_with_rng(rng).map_err(|e| {
                ThresholdError::Serialization(format!("Error ML-KEM-1024 keygen: {e:?}"))
            })?;
            let ek_bytes = ek.into_bytes().to_vec();
            let dk_arr = zeroize::Zeroizing::new(dk.into_bytes());
            let dk_bytes = dk_arr.to_vec();

            pqc_encaps_keys.push((i, ek_bytes));
            private_shares.push(PrivateShare::new(i, dk_bytes));
        }

        let key_set = Self::from_public_keys(threshold, pqc_encaps_keys)?;
        Ok((key_set, private_shares))
    }

    pub fn get_encaps_key(&self, participant_id: u32) -> Option<&[u8]> {
        self.pqc_encaps_keys
            .iter()
            .find(|(id, _)| *id == participant_id)
            .map(|(_, ek)| ek.as_slice())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(self.threshold as u32).to_le_bytes());
        buf.extend_from_slice(&(self.pqc_encaps_keys.len() as u32).to_le_bytes());
        for (id, ek) in &self.pqc_encaps_keys {
            buf.extend_from_slice(&id.to_le_bytes());
            buf.extend_from_slice(&(ek.len() as u32).to_le_bytes());
            buf.extend_from_slice(ek);
        }
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ThresholdError> {
        if bytes.len() < 8 {
            return Err(ThresholdError::Serialization(
                "ThresholdKeySet truncado".into(),
            ));
        }
        let threshold = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let count = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        if count == 0 || count > 10_000 {
            return Err(ThresholdError::Serialization(
                "Conteo de participantes fuera de rango en ThresholdKeySet".into(),
            ));
        }
        let mut offset = 8usize;
        let mut keys = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            let hdr_end = offset
                .checked_add(8)
                .ok_or_else(|| ThresholdError::Serialization("Overflow en ThresholdKeySet".into()))?;
            if bytes.len() < hdr_end {
                return Err(ThresholdError::Serialization(
                    "Cabecera de participante truncada en ThresholdKeySet".into(),
                ));
            }
            let id = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
            let ek_len = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()) as usize;
            offset = hdr_end;
            let ek_end = offset
                .checked_add(ek_len)
                .ok_or_else(|| ThresholdError::Serialization("Overflow en ek ThresholdKeySet".into()))?;
            if ek_len != 1568 || bytes.len() < ek_end {
                return Err(ThresholdError::Serialization(
                    "Clave pública ML-KEM-1024 truncada o inválida en ThresholdKeySet".into(),
                ));
            }
            keys.push((id, bytes[offset..ek_end].to_vec()));
            offset = ek_end;
        }
        if offset != bytes.len() {
            return Err(ThresholdError::Serialization(
                "Bytes residuales en ThresholdKeySet".into(),
            ));
        }
        Self::from_public_keys(threshold, keys)
    }
}
