//! Combinador de cuotas por umbral para el esquema híbrido post-cuántico.

use std::collections::HashMap;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use fips203::ml_kem_1024;

use super::share::DecryptionShare;
use crate::dkg::keyset::ThresholdKeySet;
use crate::encryption::pqc_hybrid::{PqcHybridThresholdCiphertext, PqcHybridThresholdEncryptor};
use crate::error::ThresholdError;
use crate::scalar::lagrange_coefficient;

/// Combinador de cuotas para el esquema híbrido post-cuántico.
pub struct PqcHybridDecryptionCombiner;

impl PqcHybridDecryptionCombiner {
    /// Combina las cuotas de descifrado de los validadores (Lagrange sobre Ristretto255)
    /// y utiliza la clave de decapsulación post-cuántica ML-KEM-1024 para descifrar el payload.
    pub fn combine_and_decrypt(
        key_set: &ThresholdKeySet,
        ciphertext: &PqcHybridThresholdCiphertext,
        shares: &[DecryptionShare],
        pqc_decaps_key: &ml_kem_1024::DecapsKey,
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
        let mut reconstructed_shared_classic = RistrettoPoint::default();

        for (&id, &d_point) in &valid_points {
            let lambda_i = lagrange_coefficient(id, &participant_ids);
            reconstructed_shared_classic += lambda_i * d_point;
        }

        // Descifrado final híbrido
        PqcHybridThresholdEncryptor::decrypt(ciphertext, &reconstructed_shared_classic, pqc_decaps_key)
    }
}
