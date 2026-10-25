//! Operaciones auxiliares de escalares y coeficientes de Lagrange sobre Ristretto255.

use curve25519_dalek::scalar::Scalar;

/// Calcula el coeficiente de interpolación polinomial de Lagrange en x = 0 para el participante `i`:
///
/// \[
/// \lambda_i = \prod_{j \in S, j \neq i} \frac{x_j}{x_j - x_i}
/// \]
pub fn lagrange_coefficient(participant_id: u32, all_participants: &[u32]) -> Scalar {
    debug_assert!(
        participant_id >= 1,
        "participant_id debe ser >= 1 (encontrado {})",
        participant_id
    );
    debug_assert!(
        !all_participants.is_empty(),
        "all_participants no puede estar vacío"
    );
    debug_assert!(
        all_participants.iter().all(|&id| id >= 1),
        "Todos los identificadores de participantes deben ser >= 1"
    );

    let mut numerator = Scalar::ONE;
    let mut denominator = Scalar::ONE;

    let xi = Scalar::from(participant_id);

    for &other_id in all_participants {
        if other_id == participant_id {
            continue;
        }

        let xj = Scalar::from(other_id);
        numerator *= xj;
        denominator *= xj - xi;
    }

    debug_assert!(
        denominator != Scalar::ZERO,
        "El denominador en la interpolación de Lagrange no puede ser cero"
    );

    numerator * denominator.invert()
}

/// Convierte un identificador entero u32 a un escalar de Ristretto255.
#[inline]
pub fn participant_id_to_scalar(id: u32) -> Scalar {
    Scalar::from(id)
}
