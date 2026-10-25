//! Cuotas privadas generadas para los participantes en el esquema de umbral.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use zeroize::Zeroize;

/// Cuota de clave secreta individual asignada a un participante $i$.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateShare {
    /// Identificador del participante (debe ser $\ge 1$).
    pub participant_id: u32,
    /// Valor escalar secreto $s_i = f(i)$.
    pub secret_scalar: Scalar,
}

impl PrivateShare {
    /// Crea una nueva cuota privada.
    pub fn new(participant_id: u32, secret_scalar: Scalar) -> Self {
        Self {
            participant_id,
            secret_scalar,
        }
    }

    /// Deriva la clave pública individual asociada a esta cuota $Y_i = s_i \cdot G$.
    pub fn public_key_share(&self) -> RistrettoPoint {
        self.secret_scalar * RISTRETTO_BASEPOINT_POINT
    }
}

impl Zeroize for PrivateShare {
    fn zeroize(&mut self) {
        self.participant_id.zeroize();
        self.secret_scalar = Scalar::ZERO;
    }
}
