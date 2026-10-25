//! Cuota de descifrado parcial emitida por un validador tras confirmarse el bloque en BFT.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use rand_core::{CryptoRng, RngCore};

use super::proof::DleqProof;
use crate::dkg::share::PrivateShare;
use crate::error::ThresholdError;

/// Cuota de descifrado individual $D_i = s_i \cdot R$ acompañada de su prueba ZK DLEQ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptionShare {
    /// Identificador del validador que emite la cuota.
    pub participant_id: u32,
    /// Punto de descifrado comprimido $D_i$ (32 bytes).
    pub decryption_point: [u8; 32],
    /// Prueba DLEQ que certifica que $D_i$ fue calculado honestamente con la clave $s_i$.
    pub proof: DleqProof,
}

impl DecryptionShare {
    /// Genera una cuota de descifrado válida y su correspondiente prueba ZK DLEQ.
    pub fn create<R: RngCore + CryptoRng>(
        share: &PrivateShare,
        ephemeral_point: &RistrettoPoint,
        rng: &mut R,
    ) -> Self {
        let d_point = share.secret_scalar * ephemeral_point;
        let public_share = share.public_key_share();

        let proof = DleqProof::prove(
            &share.secret_scalar,
            ephemeral_point,
            &public_share,
            &d_point,
            rng,
        );

        Self {
            participant_id: share.participant_id,
            decryption_point: d_point.compress().to_bytes(),
            proof,
        }
    }

    /// Descomprime y obtiene el punto Ristretto255 de esta cuota.
    pub fn point(&self) -> Result<RistrettoPoint, ThresholdError> {
        let compressed = CompressedRistretto(self.decryption_point);
        compressed
            .decompress()
            .ok_or(ThresholdError::InvalidCurvePoint)
    }

    /// Verifica que la cuota de descifrado sea matemáticamente legítima contra la clave pública del validador.
    pub fn verify(
        &self,
        public_share_point: &RistrettoPoint,
        ephemeral_point: &RistrettoPoint,
    ) -> Result<(), ThresholdError> {
        let d_point = self.point()?;
        self.proof
            .verify(ephemeral_point, public_share_point, &d_point)
            .map_err(|_| ThresholdError::InvalidDleqProof {
                participant_id: self.participant_id,
            })
    }
}
