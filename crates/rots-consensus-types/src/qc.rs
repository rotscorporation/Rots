//! Certificado de Quórum (Quorum Certificate - QC) con agregación de firmas post-cuánticas.

use std::collections::HashSet;
use rots_crypto_hash::Hash512;
use rots_types::BlockHeight;

use crate::error::ConsensusTypeError;
use crate::validator::ValidatorSet;
use crate::view::ViewNumber;
use crate::vote::Vote;

/// Certificado de Quórum (QC) que prueba matemáticamente el respaldo supermayoritario (> 2/3) de un bloque.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumCertificate {
    /// Hash512 del bloque certificado.
    pub block_hash: Hash512,
    /// Vista en la que se alcanzó el consenso.
    pub view: ViewNumber,
    /// Altura de bloque certificada.
    pub height: BlockHeight,
    /// Firmas post-cuánticas agregadas: vector de pares `(validator_id, signature_bytes)`.
    pub signatures: Vec<(Hash512, Vec<u8>)>,
}

impl QuorumCertificate {
    /// Construye el QC canónico de Génesis.
    pub fn genesis() -> Self {
        Self {
            block_hash: Hash512::ZERO,
            view: ViewNumber::GENESIS,
            height: BlockHeight::GENESIS,
            signatures: Vec::new(),
        }
    }

    /// Comprueba si este certificado corresponde al Génesis.
    pub fn is_genesis(&self) -> bool {
        self.block_hash.is_zero() && self.view.as_u64() == 0 && self.height.as_u64() == 0
    }

    /// Retorna el digest firmado por los votos que componen este QC.
    pub fn digest(&self) -> Hash512 {
        Vote::compute_digest(&self.block_hash, self.view, self.height)
    }

    /// Verifica que el QC contenga firmas válidas y acumuladas de validadores que superen el umbral > 2/3.
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), ConsensusTypeError> {
        if self.is_genesis() {
            return Ok(());
        }

        let digest = self.digest();
        let mut accumulated_weight: u64 = 0;
        let mut seen_voters = HashSet::new();

        for (voter_id, sig) in &self.signatures {
            // Evitamos que un mismo validador compute dos veces su peso
            if !seen_voters.insert(*voter_id) {
                continue;
            }

            let val_info = validator_set
                .get(voter_id)
                .ok_or(ConsensusTypeError::UnknownValidator(*voter_id))?;

            Vote::verify_signature_bytes(&val_info.public_key, sig, digest.as_bytes())
                .map_err(|e| ConsensusTypeError::InvalidSignature {
                    voter: *voter_id,
                    reason: e,
                })?;

            accumulated_weight += val_info.weight;
        }

        if !validator_set.has_quorum(accumulated_weight) {
            return Err(ConsensusTypeError::InsufficientQuorum {
                weight: accumulated_weight,
                required: validator_set.quorum_threshold(),
            });
        }

        Ok(())
    }
}
