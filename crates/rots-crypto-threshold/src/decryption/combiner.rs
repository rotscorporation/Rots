//! Combinador de cuotas por interpolación de Lagrange sobre F_p y descifrado AEAD.

use std::collections::HashSet;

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
            if key_set.get_encaps_key(share.participant_id).is_none()
                || seen.contains(&share.participant_id)
            {
                continue;
            }
            // AUD9-A04: Registrar `participant_id` en `seen` SOLO tras verificar criptográficamente
            // la cuota, impidiendo que una cuota corrupta censure la cuota válida del mismo validador.
            if share.verify(ct) {
                seen.insert(share.participant_id);
                valid_shares.push(share);
            }
        }

        // Ordenar cuotas determinísticamente por `participant_id` para garantizar consenso uniforme (AUD4-C08)
        valid_shares.sort_unstable_by_key(|s| s.participant_id);

        if valid_shares.len() < key_set.threshold {
            return Err(ThresholdError::InsufficientShares {
                available: valid_shares.len(),
                required: key_set.threshold,
            });
        }

        // Si se aportan más de `threshold` cuotas verificadas contra `share_commitments`,
        // exigir consistencia polinomial de grado <= t - 1. Si falla, la malformación proviene
        // del emisor del ciphertext (no de un validador honesto): devolver `AuthenticationTagMismatch`
        // en lugar de inculpar a `valid_shares[threshold]` con `InvalidVssShare` (AUD4-C08).
        if valid_shares.len() > key_set.threshold {
            let pts: Vec<(u32, FieldElement)> = valid_shares
                .iter()
                .map(|s| (s.participant_id, s.share_value))
                .collect();
            if !FeldmanVss::verify_degree_consistency(key_set.threshold, &pts)? {
                return Err(ThresholdError::AuthenticationTagMismatch);
            }
        }

        let chosen = &valid_shares[..key_set.threshold];
        let participant_ids: Vec<u32> = chosen.iter().map(|s| s.participant_id).collect();
        // AUD5-B03: Envolver `recovered_key` y `key_bytes` en `Zeroizing` RAII para borrado seguro ante error/unwind.
        let mut recovered_key = zeroize::Zeroizing::new(FieldElement::ZERO);

        for share in chosen {
            let lambda = lagrange_coefficient(share.participant_id, &participant_ids)?;
            *recovered_key = *recovered_key + (lambda * share.share_value);
        }

        let key_bytes = zeroize::Zeroizing::new(recovered_key.to_bytes());
        drop(recovered_key);

        let aad = ct.aad_digest();
        aead_open(&*key_bytes, &aad, &ct.ciphertext, &ct.auth_tag)
    }

    /// Variante estricta para consenso BFT (AUD4-C08):
    /// Exige `min(threshold + 1, total_participants)` cuotas válidas para forzar la verificación
    /// de consistencia polinomial de grado `<= t - 1` antes de descifrar, eliminando la divergencia
    /// entre nodos que reciben `t` vs `t + 1` cuotas ante un ciphertext malformado por el emisor.
    pub fn combine_and_decrypt_canonical_quorum(
        key_set: &ThresholdKeySet,
        ct: &ThresholdCiphertext,
        shares: &[DecryptionShare],
    ) -> Result<Vec<u8>, ThresholdError> {
        let required_for_consistency = key_set
            .threshold
            .saturating_add(1)
            .min(key_set.total_participants);
        let mut valid_count = 0usize;
        let mut seen = HashSet::new();
        for share in shares {
            if key_set.get_encaps_key(share.participant_id).is_some()
                && !seen.contains(&share.participant_id)
                && share.verify(ct)
            {
                seen.insert(share.participant_id);
                valid_count += 1;
            }
        }
        if valid_count < required_for_consistency {
            return Err(ThresholdError::InsufficientShares {
                available: valid_count,
                required: required_for_consistency,
            });
        }
        Self::combine_and_decrypt(key_set, ct, shares)
    }

    /// A-01: Descifrado determinista en consenso BFT sobre el subconjunto canónico exacto
    /// de `threshold` cuotas acordadas en el bloque de revelación (elimina ambigüedad/chain split
    /// entre nodos que reciben distintos subconjuntos de cuotas ante un ciphertext malformado).
    pub fn combine_and_decrypt_fixed_set(
        key_set: &ThresholdKeySet,
        ct: &ThresholdCiphertext,
        canonical_shares: &[DecryptionShare],
    ) -> Result<Vec<u8>, ThresholdError> {
        if canonical_shares.len() != key_set.threshold {
            return Err(ThresholdError::InsufficientShares {
                available: canonical_shares.len(),
                required: key_set.threshold,
            });
        }
        Self::combine_and_decrypt(key_set, ct, canonical_shares)
    }
}
