//! Polinomios sobre el cuerpo escalar de Ristretto255 para esquemas de Shamir.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};

use crate::scalar::participant_id_to_scalar;

/// Polinomio de grado `t` sobre el cuerpo escalar de Ristretto255:
///
/// \[
/// f(x) = a_0 + a_1 x + a_2 x^2 + \dots + a_t x^t
/// \]
#[derive(Clone, Debug)]
pub struct Polynomial {
    /// Coeficientes del polinomio [a_0, a_1, ..., a_t].
    pub coefficients: Vec<Scalar>,
}

impl Polynomial {
    /// Genera un polinomio aleatorio de grado especificado usando un generador criptográficamente seguro.
    pub fn random<R: RngCore + CryptoRng>(degree: usize, rng: &mut R) -> Self {
        let mut coefficients = Vec::with_capacity(degree + 1);
        for _ in 0..=degree {
            coefficients.push(Scalar::random(rng));
        }
        Self { coefficients }
    }

    /// Crea un polinomio a partir de coeficientes explícitos.
    pub fn from_coefficients(coefficients: Vec<Scalar>) -> Self {
        Self { coefficients }
    }

    /// Grado del polinomio (número de coeficientes - 1).
    pub fn degree(&self) -> usize {
        self.coefficients.len().saturating_sub(1)
    }

    /// Término independiente $a_0 = f(0)$ (el secreto compartido principal).
    pub fn constant_term(&self) -> Scalar {
        self.coefficients.first().copied().unwrap_or(Scalar::ZERO)
    }

    /// Evalúa el polinomio en $x$ utilizando el método de Horner:
    ///
    /// \[
    /// f(x) = a_0 + x(a_1 + x(a_2 + \dots))
    /// \]
    pub fn evaluate(&self, participant_id: u32) -> Scalar {
        let x = participant_id_to_scalar(participant_id);
        let mut result = Scalar::ZERO;

        for coeff in self.coefficients.iter().rev() {
            result = result * x + coeff;
        }

        result
    }

    /// Genera los compromisos de Feldman multiplicando cada coeficiente por el punto base de la curva:
    ///
    /// \[
    /// C_k = a_k \cdot G
    /// \]
    pub fn commitments(&self) -> Vec<RistrettoPoint> {
        self.coefficients
            .iter()
            .map(|coeff| coeff * RISTRETTO_BASEPOINT_POINT)
            .collect()
    }
}
