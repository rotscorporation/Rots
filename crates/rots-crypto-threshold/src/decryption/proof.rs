//! Prueba de Conocimiento Cero DLEQ (Discrete Log Equality) de Chaum-Pedersen.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};

use crate::error::ThresholdError;

/// Etiqueta de dominio estricta para el desafío Fiat-Shamir de la prueba DLEQ.
pub const DOMAIN_DLEQ_CHALLENGE: &[u8] = b"ROTS-DLEQ-PROOF-CHALLENGE-V1";

/// Prueba de que dos pares de puntos comparten el mismo logaritmo discreto:
///
/// \[
/// \log_G(Y_i) == \log_R(D_i) == s_i
/// \]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DleqProof {
    /// Desafío escalar de Fiat-Shamir $c$.
    pub challenge: Scalar,
    /// Respuesta escalar $z = w + c \cdot s_i$.
    pub response: Scalar,
}

impl DleqProof {
    /// Genera una prueba DLEQ no interactiva de que $Y_i = s_i \cdot G$ y $D_i = s_i \cdot R$.
    pub fn prove<R: RngCore + CryptoRng>(
        secret_scalar: &Scalar,
        ephemeral_point: &RistrettoPoint,
        public_share_point: &RistrettoPoint,
        decryption_share_point: &RistrettoPoint,
        rng: &mut R,
    ) -> Self {
        let w = Scalar::random(rng);
        let a = w * RISTRETTO_BASEPOINT_POINT;
        let b = w * ephemeral_point;

        let challenge = Self::compute_challenge(
            ephemeral_point,
            public_share_point,
            decryption_share_point,
            &a,
            &b,
        );

        let response = w + challenge * secret_scalar;

        Self {
            challenge,
            response,
        }
    }

    /// Verifica la validez matemática de la prueba DLEQ.
    pub fn verify(
        &self,
        ephemeral_point: &RistrettoPoint,
        public_share_point: &RistrettoPoint,
        decryption_share_point: &RistrettoPoint,
    ) -> Result<(), ThresholdError> {
        let a_prime = self.response * RISTRETTO_BASEPOINT_POINT - self.challenge * public_share_point;
        let b_prime = self.response * ephemeral_point - self.challenge * decryption_share_point;

        let expected_challenge = Self::compute_challenge(
            ephemeral_point,
            public_share_point,
            decryption_share_point,
            &a_prime,
            &b_prime,
        );

        if self.challenge == expected_challenge {
            Ok(())
        } else {
            Err(ThresholdError::InvalidDleqProof { participant_id: 0 })
        }
    }

    /// Deriva el desafío escalar utilizando BLAKE3 con separación de dominios sobre todos los puntos.
    fn compute_challenge(
        r: &RistrettoPoint,
        y: &RistrettoPoint,
        d: &RistrettoPoint,
        a: &RistrettoPoint,
        b: &RistrettoPoint,
    ) -> Scalar {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_DLEQ_CHALLENGE);
        hasher.update(RISTRETTO_BASEPOINT_POINT.compress().as_bytes());
        hasher.update(r.compress().as_bytes());
        hasher.update(y.compress().as_bytes());
        hasher.update(d.compress().as_bytes());
        hasher.update(a.compress().as_bytes());
        hasher.update(b.compress().as_bytes());

        let mut hash_bytes = [0u8; 64];
        let mut reader = hasher.finalize_xof();
        reader.fill(&mut hash_bytes);

        Scalar::from_bytes_mod_order_wide(&hash_bytes)
    }

    /// Serializa la prueba a bytes: 32 bytes (desafío) + 32 bytes (respuesta) = 64 bytes.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..32].copy_from_slice(self.challenge.as_bytes());
        out[32..64].copy_from_slice(self.response.as_bytes());
        out
    }

    /// Deserializa la prueba a partir de 64 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ThresholdError> {
        if bytes.len() != 64 {
            return Err(ThresholdError::Serialization(
                "Longitud de prueba DLEQ debe ser exactamente 64 bytes".into(),
            ));
        }

        let mut c_bytes = [0u8; 32];
        c_bytes.copy_from_slice(&bytes[0..32]);
        let challenge = Option::from(Scalar::from_canonical_bytes(c_bytes))
            .ok_or(ThresholdError::Serialization("Desafío DLEQ no canónico".into()))?;

        let mut z_bytes = [0u8; 32];
        z_bytes.copy_from_slice(&bytes[32..64]);
        let response = Option::from(Scalar::from_canonical_bytes(z_bytes))
            .ok_or(ThresholdError::Serialization("Respuesta DLEQ no canónica".into()))?;

        Ok(Self {
            challenge,
            response,
        })
    }
}
