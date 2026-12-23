//! Cuota privada post-cuántica (ML-KEM-1024 DecapsKey) de un validador participante.

use core::fmt;
use zeroize::Zeroize;

use crate::error::ThresholdError;

/// Cuota privada de descifrado por umbral protegida por ML-KEM-1024.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateShare {
    pub participant_id: u32,
    pub pqc_decaps_key: Vec<u8>,
}

impl fmt::Debug for PrivateShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateShare")
            .field("participant_id", &self.participant_id)
            .field("pqc_decaps_key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for PrivateShare {
    fn drop(&mut self) {
        self.pqc_decaps_key.zeroize();
    }
}

impl Zeroize for PrivateShare {
    fn zeroize(&mut self) {
        self.participant_id = 0;
        self.pqc_decaps_key.zeroize();
    }
}

impl PrivateShare {
    pub fn new(participant_id: u32, pqc_decaps_key: Vec<u8>) -> Self {
        Self {
            participant_id,
            pqc_decaps_key,
        }
    }

    /// Exporta la cuota privada envuelta en `Zeroizing<Vec<u8>>` para borrado seguro RAII (AUD9-B01).
    pub fn to_zeroizing_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        let mut buf = Vec::with_capacity(8 + self.pqc_decaps_key.len());
        buf.extend_from_slice(&self.participant_id.to_le_bytes());
        buf.extend_from_slice(&(self.pqc_decaps_key.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.pqc_decaps_key);
        zeroize::Zeroizing::new(buf)
    }

    #[deprecated(note = "AUD9-B01: Usar `to_zeroizing_bytes()` para garantizar borrado seguro RAII en memoria.")]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_zeroizing_bytes().to_vec()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ThresholdError> {
        if bytes.len() < 8 {
            return Err(ThresholdError::Serialization(
                "PrivateShare truncado".into(),
            ));
        }
        let participant_id = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        if participant_id == 0 {
            return Err(ThresholdError::InvalidParticipantId(0));
        }
        let dk_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        if dk_len != 3168 || bytes.len() != 8 + dk_len {
            return Err(ThresholdError::Serialization(
                "Longitud inválida de DecapsKey en PrivateShare".into(),
            ));
        }
        Ok(Self {
            participant_id,
            pqc_decaps_key: bytes[8..].to_vec(),
        })
    }
}
