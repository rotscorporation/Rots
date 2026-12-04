//! Cuota parcial de descifrado por umbral post-cuántica (Shamir F_p + compromiso BLAKE3-512).

use core::fmt;
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, SerDes};
use zeroize::Zeroize;

use crate::dkg::{FeldmanVss, PrivateShare};
use crate::encryption::ciphertext::ThresholdCiphertext;
use crate::encryption::encryptor::unwrap_share_bytes;
use crate::error::ThresholdError;
use crate::field::FieldElement;

/// Cuota de descifrado parcial emitida por un validador tras sellar el bloque.
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptionShare {
    pub participant_id: u32,
    pub share_value: FieldElement,
    pub salt: [u8; 32],
}

impl fmt::Debug for DecryptionShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptionShare")
            .field("participant_id", &self.participant_id)
            .field("share_value", &"[REDACTED]")
            .field("salt", &"[REDACTED]")
            .finish()
    }
}

impl Drop for DecryptionShare {
    fn drop(&mut self) {
        self.share_value.zeroize();
        self.salt.zeroize();
    }
}

impl DecryptionShare {
    /// Desencapsula la cuota asignada al validador mediante ML-KEM-1024 y genera el `DecryptionShare`.
    pub fn generate(
        private_share: &PrivateShare,
        ct: &ThresholdCiphertext,
    ) -> Result<Self, ThresholdError> {
        let enc_share = ct
            .find_share_for_participant(private_share.participant_id)
            .ok_or(ThresholdError::InvalidParticipantId(private_share.participant_id))?;

        let mut dk_arr: [u8; 3168] = private_share
            .pqc_decaps_key
            .as_slice()
            .try_into()
            .map_err(|_| {
                ThresholdError::Serialization("Longitud inválida de DecapsKey ML-KEM-1024".into())
            })?;
        let dk_res = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr);
        dk_arr.zeroize();
        let dk = dk_res.map_err(|e| {
            ThresholdError::Serialization(format!("DecapsKey ML-KEM-1024 inválida: {e:?}"))
        })?;

        let kem_ct_arr: [u8; 1568] = enc_share.kem_ciphertext.as_slice().try_into().map_err(|_| {
            ThresholdError::Serialization("Longitud inválida de CipherText ML-KEM-1024".into())
        })?;
        let kem_ct = ml_kem_1024::CipherText::try_from_bytes(kem_ct_arr).map_err(|e| {
            ThresholdError::Serialization(format!("CipherText ML-KEM-1024 inválido: {e:?}"))
        })?;

        let mut ss = dk
            .try_decaps(&kem_ct)
            .map_err(|e| {
                ThresholdError::Serialization(format!("Fallo desencapsulando ML-KEM: {e:?}"))
            })?
            .into_bytes();

        let unwrap_res = unwrap_share_bytes(&ss, private_share.participant_id, &enc_share.encrypted_share);
        ss.zeroize();
        let mut plain64 = unwrap_res?;

        let mut val_bytes = [0u8; 32];
        val_bytes.copy_from_slice(&plain64[0..32]);
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&plain64[32..64]);
        plain64.zeroize();

        let share_value_opt = FieldElement::from_canonical_bytes(&val_bytes);
        val_bytes.zeroize();
        let Some(share_value) = share_value_opt else {
            salt.zeroize();
            return Err(ThresholdError::Serialization(
                "Valor de cuota fuera de rango canónico F_p".into(),
            ));
        };

        let share = Self {
            participant_id: private_share.participant_id,
            share_value,
            salt,
        };

        if !share.verify(ct) {
            return Err(ThresholdError::InvalidVssShare {
                participant_id: private_share.participant_id,
            });
        }

        Ok(share)
    }

    /// Verifica en O(1) contra el compromiso BLAKE3-512 publicado en `ThresholdCiphertext`.
    pub fn verify(&self, ct: &ThresholdCiphertext) -> bool {
        let Some(expected) = ct.commitment_for(self.participant_id) else {
            return false;
        };
        FeldmanVss::commit_share(self.participant_id, &self.share_value, &self.salt) == expected
    }

    /// Serializa una cuota de descifrado (68 bytes fijos: id 4B + share_value 32B + salt 32B).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(68);
        buf.extend_from_slice(&self.participant_id.to_le_bytes());
        buf.extend_from_slice(&self.share_value.to_bytes());
        buf.extend_from_slice(&self.salt);
        buf
    }

    /// Deserializa una cuota de descifrado verificando longitud exacta y canonicidad en F_p.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ThresholdError> {
        if bytes.len() != 68 {
            return Err(ThresholdError::Serialization(
                "Longitud inválida de DecryptionShare (esperado 68 bytes)".into(),
            ));
        }
        let participant_id = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        if participant_id == 0 {
            return Err(ThresholdError::InvalidParticipantId(0));
        }
        let mut val_bytes = [0u8; 32];
        val_bytes.copy_from_slice(&bytes[4..36]);
        let share_value = FieldElement::from_canonical_bytes(&val_bytes).ok_or_else(|| {
            val_bytes.zeroize();
            ThresholdError::Serialization("Valor de DecryptionShare fuera de rango F_p".into())
        })?;
        val_bytes.zeroize();
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&bytes[36..68]);
        Ok(Self {
            participant_id,
            share_value,
            salt,
        })
    }
}
