//! Verificación de cuotas Shamir sobre F_p: compromisos BLAKE3-512 y consistencia de grado polinomial.

use rots_crypto_hash::{hash512_with_domain, Hash512};

use crate::error::ThresholdError;
use crate::field::FieldElement;

pub const DOMAIN_THRESHOLD_SHARE_COMMIT: &[u8] = b"ROTS-THRESHOLD-SHARE-COMMIT-V2";
pub const DOMAIN_THRESHOLD_POLY_COMMIT: &[u8] = b"ROTS-THRESHOLD-POLY-COMMIT-V2";

/// Compromisos verificables basados en hash BLAKE3-512 para cuotas de Shamir sobre F_p.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeldmanVss {
    /// Compromisos individuales indexados por `participant_id`.
    pub share_commitments: Vec<(u32, Hash512)>,
}

impl FeldmanVss {
    /// Calcula el compromiso hash BLAKE3-512 de una cuota `(participant_id, share_value, salt)`.
    /// AUD7-M04: Usa buffer `Zeroizing` en stack para no dejar residuos de cuotas ni sales en heap.
    pub fn commit_share(participant_id: u32, share_value: &FieldElement, salt: &[u8; 32]) -> Hash512 {
        let mut buf = zeroize::Zeroizing::new([0u8; 4 + 32 + 32]);
        buf[0..4].copy_from_slice(&participant_id.to_le_bytes());
        buf[4..36].copy_from_slice(&share_value.to_bytes());
        buf[36..68].copy_from_slice(salt);
        hash512_with_domain(DOMAIN_THRESHOLD_SHARE_COMMIT, &buf[..])
    }

    /// Calcula el compromiso hash sobre el vector completo de coeficientes de un polinomio de grado `t - 1`.
    /// AUD7-M04: Usa `Zeroizing<Vec<u8>>` para borrar los coeficientes secretos (`f(0)` incluido) al salir.
    pub fn commit_polynomial(coefficients: &[FieldElement], salt: &[u8; 32]) -> Hash512 {
        let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(4 + coefficients.len() * 32 + 32));
        buf.extend_from_slice(&(coefficients.len() as u32).to_le_bytes());
        for c in coefficients {
            buf.extend_from_slice(&c.to_bytes());
        }
        buf.extend_from_slice(salt);
        hash512_with_domain(DOMAIN_THRESHOLD_POLY_COMMIT, &buf)
    }

    /// Verifica en tiempo O(1) que una cuota revelada coincide con su compromiso hash.
    pub fn verify_share(
        &self,
        participant_id: u32,
        share_value: &FieldElement,
        salt: &[u8; 32],
    ) -> bool {
        let Some((_, expected)) = self
            .share_commitments
            .iter()
            .find(|(id, _)| *id == participant_id)
        else {
            return false;
        };
        Self::commit_share(participant_id, share_value, salt) == *expected
    }

    /// Verifica algebraicamente en F_p que un conjunto de cuotas `>= threshold` pertenece a un único
    /// polinomio de grado estricto `<= threshold - 1` mediante evaluación de Lagrange en todos los puntos adicionales.
    /// Valida estrictamente unicidad de todos los `participant_id` y rechaza `id == 0` en todos los casos.
    pub fn verify_degree_consistency(
        threshold: usize,
        shares: &[(u32, FieldElement)],
    ) -> Result<bool, ThresholdError> {
        if threshold == 0 {
            return Err(ThresholdError::InvalidThreshold {
                threshold,
                total: shares.len(),
            });
        }
        if shares.len() < threshold {
            return Err(ThresholdError::InsufficientShares {
                available: shares.len(),
                required: threshold,
            });
        }

        // Validar id != 0 y unicidad global de participant_id ANTES de cualquier retorno temprano
        let mut seen_ids = std::collections::HashSet::with_capacity(shares.len());
        for &(pid, _) in shares {
            if pid == 0 {
                return Err(ThresholdError::InvalidParticipantId(0));
            }
            if !seen_ids.insert(pid) {
                return Err(ThresholdError::LagrangeInterpolationZeroDenominator);
            }
        }

        if shares.len() == threshold {
            return Ok(true);
        }

        let base = &shares[..threshold];
        for &(x_target_u32, y_expected) in &shares[threshold..] {
            let x_target = FieldElement::from_u64(x_target_u32 as u64);
            let mut y_interp = FieldElement::ZERO;

            for (i, &(xi_u32, yi)) in base.iter().enumerate() {
                let xi = FieldElement::from_u64(xi_u32 as u64);
                let mut num = FieldElement::ONE;
                let mut den = FieldElement::ONE;
                for (j, &(xj_u32, _)) in base.iter().enumerate() {
                    if j == i {
                        continue;
                    }
                    let xj = FieldElement::from_u64(xj_u32 as u64);
                    num = num * (x_target - xj);
                    let diff = xi - xj;
                    if diff == FieldElement::ZERO {
                        return Err(ThresholdError::LagrangeInterpolationZeroDenominator);
                    }
                    den = den * diff;
                }
                let basis = num * den.invert();
                y_interp = y_interp + (yi * basis);
            }

            if y_interp != y_expected {
                return Ok(false);
            }
        }

        Ok(true)
    }
}
