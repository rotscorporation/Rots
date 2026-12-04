//! Compromisos post-cuánticos puros (BLAKE3-512) sin componente de curva elíptica.

use rots_crypto_hash::Hash512;

use super::commitment::{IntoAmount128, PedersenCommitment};
use crate::error::ZkError;
use crate::generators::Scalar;

pub const DOMAIN_PQC_ZK_COMMITMENT: &[u8] = b"ROTS-PQC-ZK-COMMITMENT-BLAKE3-512-V1";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PqcDualBindingCommitment {
    pub pedersen: PedersenCommitment,
    pub pqc_binding: Hash512,
}

impl PqcDualBindingCommitment {
    pub fn commit<V: IntoAmount128>(value: V, blinding: &Scalar) -> Self {
        let pedersen = PedersenCommitment::commit(value, blinding);
        Self {
            pedersen,
            pqc_binding: pedersen.digest,
        }
    }

    pub fn commit_public<V: IntoAmount128>(value: V) -> Self {
        Self::commit(value, &Scalar::ZERO)
    }

    pub fn verify_opening<V: IntoAmount128>(&self, value: V, blinding: &Scalar) -> bool {
        self.pedersen.verify_opening(value, blinding)
    }

    pub fn to_bytes(&self) -> [u8; 64] {
        self.pedersen.to_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        let pedersen = PedersenCommitment::from_bytes(bytes)?;
        Ok(Self {
            pedersen,
            pqc_binding: pedersen.digest,
        })
    }
}
