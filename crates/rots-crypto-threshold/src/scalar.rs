//! Operaciones auxiliares sobre cuerpo finito F_p y coeficientes de Lagrange.

use std::collections::HashSet;
use crate::error::ThresholdError;
use crate::field::FieldElement;

/// Calcula el coeficiente de interpolación polinomial de Lagrange en x = 0 para el participante `i`:
///
/// \[
/// \lambda_i = \prod_{j \in S, j \neq i} \frac{x_j}{x_j - x_i} \pmod p
/// \]
pub fn lagrange_coefficient(
    participant_id: u32,
    all_participants: &[u32],
) -> Result<FieldElement, ThresholdError> {
    if participant_id < 1 {
        return Err(ThresholdError::InvalidParticipantId(participant_id));
    }
    if all_participants.is_empty() {
        return Err(ThresholdError::InsufficientShares {
            available: 0,
            required: 1,
        });
    }

    let mut seen = HashSet::with_capacity(all_participants.len());
    for &id in all_participants {
        if id < 1 {
            return Err(ThresholdError::InvalidParticipantId(id));
        }
        if !seen.insert(id) {
            return Err(ThresholdError::LagrangeInterpolationZeroDenominator);
        }
    }
    if !seen.contains(&participant_id) {
        return Err(ThresholdError::InvalidParticipantId(participant_id));
    }

    let mut numerator = FieldElement::ONE;
    let mut denominator = FieldElement::ONE;

    let xi = FieldElement::from_u64(participant_id as u64);

    for &other_id in all_participants {
        if other_id == participant_id {
            continue;
        }

        let xj = FieldElement::from_u64(other_id as u64);
        numerator = numerator * xj;
        let diff = xj - xi;
        if diff == FieldElement::ZERO {
            return Err(ThresholdError::LagrangeInterpolationZeroDenominator);
        }
        denominator = denominator * diff;
    }

    if denominator == FieldElement::ZERO {
        return Err(ThresholdError::LagrangeInterpolationZeroDenominator);
    }

    Ok(numerator * denominator.invert())
}

#[inline]
pub fn participant_id_to_field(id: u32) -> FieldElement {
    FieldElement::from_u64(id as u64)
}
