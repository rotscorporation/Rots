//! Polinomios secretos sobre F_p para Shamir Secret Sharing post-cuántico.

use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

use crate::error::ThresholdError;
use crate::field::FieldElement;

/// Polinomio de grado `t - 1` sobre el cuerpo finito primo F_p.
#[derive(Clone, Debug)]
pub struct Polynomial {
    coefficients: Vec<FieldElement>,
}

impl Drop for Polynomial {
    fn drop(&mut self) {
        for c in &mut self.coefficients {
            c.zeroize();
        }
    }
}

impl Polynomial {
    /// Genera un polinomio aleatorio de grado `threshold - 1` con término constante `secret`.
    pub fn random_with_secret<R: RngCore + CryptoRng>(
        secret: FieldElement,
        threshold: usize,
        rng: &mut R,
    ) -> Result<Self, ThresholdError> {
        if threshold == 0 {
            return Err(ThresholdError::InvalidThreshold {
                threshold,
                total: 0,
            });
        }
        let mut coefficients = Vec::with_capacity(threshold);
        coefficients.push(secret);
        for _ in 1..threshold {
            coefficients.push(FieldElement::random(rng));
        }
        Ok(Self { coefficients })
    }

    #[inline]
    pub fn degree(&self) -> usize {
        self.coefficients.len().saturating_sub(1)
    }

    #[inline]
    pub fn secret(&self) -> FieldElement {
        self.coefficients[0]
    }

    /// Evalúa f(x) mediante regla de Horner sobre F_p.
    pub fn evaluate(&self, x: FieldElement) -> FieldElement {
        let mut acc = FieldElement::ZERO;
        for coeff in self.coefficients.iter().rev() {
            acc = (acc * x) + *coeff;
        }
        acc
    }

    #[inline]
    pub fn coefficients(&self) -> &[FieldElement] {
        &self.coefficients
    }
}
