//! Combinador de cuotas por umbral y reconstructor del secreto para descifrado final.

use std::collections::HashMap;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};

use super::share::DecryptionShare;
use crate::dkg::keyset::ThresholdKeySet;
use crate::encryption::ciphertext::ThresholdCiphertext;
use crate::encryption::encryptor::ThresholdEncryptor;
use crate::error::ThresholdError;
use crate::scalar::lagrange_coefficient;

/// Agregador y validador de cuotas de descifrado emitidas por los validadores tras el consenso.
pub struct DecryptionCombiner;

impl DecryptionCombiner {
    /// Combina un conjunto de cuotas válidas para reconstruir el secreto compartido $S = r \cdot a_0 \cdot G = a_0 \cdot R$
    /// y descifrar el payload original de la transacción.
    pub fn combine_and_decrypt(
        key_set: &ThresholdKeySet,
        ciphertext: &ThresholdCiphertext,
        shares: &[DecryptionShare],
    ) -> Result<Vec<u8>, ThresholdError> {
        if shares.len() < key_set.threshold {
            return Err(ThresholdError::InsufficientShares {
                available: shares.len(),
                required: key_set.threshold,
            });
        }

        let compressed_r = CompressedRistretto(ciphertext.ephemeral_pubkey);
        let ephemeral_point = compressed_r
            .decompress()
            .ok_or(ThresholdError::InvalidCurvePoint)?;

        // Filtrar y deduplicar cuotas válidas
        let mut valid_points = HashMap::with_capacity(shares.len());

        for share in shares {
            if valid_points.contains_key(&share.participant_id) {
                continue;
            }

            let public_share = key_set
                .get_public_share(share.participant_id)
                .ok_or(ThresholdError::InvalidParticipantId(share.participant_id))?;

            share.verify(&public_share, &ephemeral_point)?;
            valid_points.insert(share.participant_id, share.point()?);

            if valid_points.len() == key_set.threshold {
                break;
            }
        }

        if valid_points.len() < key_set.threshold {
            return Err(ThresholdError::InsufficientShares {
                available: valid_points.len(),
                required: key_set.threshold,
            });
        }

        // Reconstrucción de Lagrange sobre los puntos de la curva
        let participant_ids: Vec<u32> = valid_points.keys().copied().collect();
        let mut reconstructed_shared_secret = RistrettoPoint::default();

        for (&id, &d_point) in &valid_points {
            let lambda_i = lagrange_coefficient(id, &participant_ids);
            reconstructed_shared_secret += lambda_i * d_point;
        }

        // Descifrar simétricamente con el secreto compartido reconstruido
        ThresholdEncryptor::decrypt_with_shared_secret(ciphertext, &reconstructed_shared_secret)
    }
}
