//! Combinador de cuotas por interpolación de Lagrange sobre F_p y descifrado AEAD.

use std::collections::HashSet;
use zeroize::Zeroize;

use crate::decryption::share::DecryptionShare;
use crate::dkg::{FeldmanVss, ThresholdKeySet};
use crate::encryption::ciphertext::ThresholdCiphertext;
use crate::encryption::encryptor::aead_open;
use crate::error::ThresholdError;
use crate::field::FieldElement;
use crate::scalar::lagrange_coefficient;

pub struct DecryptionCombiner;

impl DecryptionCombiner {
    /// Verifica vinculación del comité (`committee_hash`), membresía de cada participante en `key_set`,
    /// compromisos BLAKE3-512, consistencia polinomial de grado `<= t - 1` y descifra el texto cifrado
    /// autenticando el AAD completo (`committee_hash`, `share_commitments`, `encapsulated_shares`).
    pub fn combine_and_decrypt(
        key_set: &ThresholdKeySet,
        ct: &ThresholdCiphertext,
        shares: &[DecryptionShare],
    ) -> Result<Vec<u8>, ThresholdError> {
        if ct.committee_hash != key_set.committee_hash {
            return Err(ThresholdError::AuthenticationTagMismatch);
        }

        let mut valid_shares: Vec<&DecryptionShare> = Vec::with_capacity(shares.len());
        let mut seen = HashSet::new();

        for share in shares {
            if key_set.get_encaps_key(share.participant_id).is_none() {
                continue;
            }
            if !seen.insert(share.participant_id) {
                continue;
            }
            if share.verify(ct) {
                valid_shares.push(share);
            }
        }

        if valid_shares.len() < key_set.threshold {
            return Err(ThresholdError::InsufficientShares {
                available: valid_shares.len(),
                required: key_set.threshold,
            });
        }

        // Si se aportan más de `threshold` cuotas válidas, exigir consistencia polinomial de grado <= t - 1
        if valid_shares.len() > key_set.threshold {
            let pts: Vec<(u32, FieldElement)> = valid_shares
                .iter()
                .map(|s| (s.participant_id, s.share_value))
                .collect();
            if !FeldmanVss::verify_degree_consistency(key_set.threshold, &pts)? {
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: valid_shares[key_set.threshold].participant_id,
                });
            }
        }

        let chosen = &valid_shares[..key_set.threshold];
        let participant_ids: Vec<u32> = chosen.iter().map(|s| s.participant_id).collect();
        let mut recovered_key = FieldElement::ZERO;

        for share in chosen {
            let lambda = lagrange_coefficient(share.participant_id, &participant_ids)?;
            recovered_key = recovered_key + (lambda * share.share_value);
        }

        let mut key_bytes = recovered_key.to_bytes();
        recovered_key.zeroize();

        let aad = ct.aad_digest();
        let plaintext = aead_open(&key_bytes, &aad, &ct.ciphertext, &ct.auth_tag);
        key_bytes.zeroize();
        plaintext
    }
}
