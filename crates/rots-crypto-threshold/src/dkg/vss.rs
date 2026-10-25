//! Esquema de Verificación de Cuotas Secretas de Feldman (Feldman VSS).

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;

use super::share::PrivateShare;
use crate::error::ThresholdError;
use crate::scalar::participant_id_to_scalar;

/// Verificador de cuotas secretas utilizando compromisos homomórficos en la curva elíptica.
pub struct FeldmanVss;

impl FeldmanVss {
    /// Verifica que la cuota privada $s_i$ del participante $i$ cumpla matemáticamente la ecuación:
    ///
    /// \[
    /// s_i \cdot G = \sum_{k=0}^{t} i^k \cdot C_k
    /// \]
    pub fn verify_share(
        share: &PrivateShare,
        commitments: &[RistrettoPoint],
    ) -> Result<(), ThresholdError> {
        if commitments.is_empty() {
            return Err(ThresholdError::InvalidThreshold {
                threshold: 0,
                total: 0,
            });
        }

        let lhs = share.secret_scalar * RISTRETTO_BASEPOINT_POINT;

        let x = participant_id_to_scalar(share.participant_id);
        let mut x_pow = Scalar::ONE;
        let mut rhs = RistrettoPoint::default();

        for commitment in commitments {
            rhs += x_pow * commitment;
            x_pow *= x;
        }

        if lhs == rhs {
            Ok(())
        } else {
            Err(ThresholdError::InvalidVssShare {
                participant_id: share.participant_id,
            })
        }
    }
}
