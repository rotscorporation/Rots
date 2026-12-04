//! Votos de expiración (TimeoutVote) y Certificados de Timeout (TC) para View-Change seguro en HotStuff BFT.

use std::collections::HashSet;
use rots_crypto_hash::{hash512_with_domain, Hash512};

use crate::error::ConsensusTypeError;
use crate::qc::QuorumCertificate;
use crate::validator::ValidatorSet;
use crate::view::ViewNumber;
use crate::vote::Vote;

/// Dominio de separación criptográfica para votos de Timeout BFT.
pub const DOMAIN_BFT_TIMEOUT: &[u8] = b"ROTS-BFT-TIMEOUT-V1";
const DOMAIN_BFT_TIMEOUT_CERT: &[u8] = b"ROTS-BFT-TIMEOUT-CERT-V1";

/// Voto firmado por un validador indicando que la vista actual expiró sin quórum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeoutVote {
    pub view: ViewNumber,
    pub voter_id: Hash512,
    pub high_qc_view: ViewNumber,
    pub signature: Vec<u8>,
}

impl TimeoutVote {
    /// Calcula el digest canónico firmado por un TimeoutVote.
    pub fn compute_digest(view: ViewNumber, high_qc_view: ViewNumber) -> Hash512 {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&view.as_u64().to_le_bytes());
        buf[8..16].copy_from_slice(&high_qc_view.as_u64().to_le_bytes());
        hash512_with_domain(DOMAIN_BFT_TIMEOUT, &buf)
    }

    pub fn digest(&self) -> Hash512 {
        Self::compute_digest(self.view, self.high_qc_view)
    }

    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), ConsensusTypeError> {
        if self.view.as_u64() >= u64::MAX - 1 {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Vista de TimeoutVote cercana a u64::MAX rechazada".into(),
            ));
        }
        if self.high_qc_view >= self.view {
            return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                "TimeoutVote inválido: high_qc_view ({}) debe ser menor que view ({})",
                self.high_qc_view, self.view
            )));
        }
        let val_info = validator_set
            .get(&self.voter_id)
            .ok_or(ConsensusTypeError::UnknownValidator(self.voter_id))?;

        let digest = self.digest();
        Vote::verify_signature_bytes(&val_info.public_key, &self.signature, digest.as_bytes())
            .map_err(|e| ConsensusTypeError::InvalidSignature {
                voter: self.voter_id,
                reason: e,
            })
    }
}

/// Certificado de Timeout (TC) que demuestra supermayoría (> 2/3) para avanzar de vista de forma sincronizada.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeoutCertificate {
    pub view: ViewNumber,
    /// Tuplas `(voter_id, high_qc_view, signature_bytes)`.
    pub signatures: Vec<(Hash512, ViewNumber, Vec<u8>)>,
    /// Certificado de quórum más alto conocido entre los participantes (opcional para transporte seguro en view-change).
    pub high_qc: Option<QuorumCertificate>,
}

impl TimeoutCertificate {
    /// Calcula el digest canónico completo del certificado de timeout (incluyendo firmas y high_qc).
    pub fn digest(&self) -> Hash512 {
        let mut buf = Vec::with_capacity(16 + self.signatures.len() * 128);
        buf.extend_from_slice(&self.view.as_u64().to_le_bytes());
        buf.extend_from_slice(&(self.signatures.len() as u32).to_le_bytes());
        for (voter, hq_view, sig) in &self.signatures {
            buf.extend_from_slice(voter.as_bytes());
            buf.extend_from_slice(&hq_view.as_u64().to_le_bytes());
            buf.extend_from_slice(&(sig.len() as u32).to_le_bytes());
            buf.extend_from_slice(sig);
        }
        if let Some(ref qc) = self.high_qc {
            buf.push(1u8);
            buf.extend_from_slice(qc.digest().as_bytes());
        } else {
            buf.push(0u8);
        }
        hash512_with_domain(DOMAIN_BFT_TIMEOUT_CERT, &buf)
    }

    /// Verifica que el TC contenga firmas válidas únicas supermayoritarias (> 2/3) para la vista dada.
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), ConsensusTypeError> {
        if self.view.as_u64() >= u64::MAX - 1 {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Vista de TimeoutCertificate cercana a u64::MAX rechazada".into(),
            ));
        }
        let mut accumulated_weight: u64 = 0;
        let mut max_high_qc_view = ViewNumber::GENESIS;
        let mut seen_voters = HashSet::with_capacity(self.signatures.len());
        let mut to_verify = Vec::with_capacity(self.signatures.len());

        for (voter_id, high_qc_view, sig) in &self.signatures {
            if *high_qc_view >= self.view {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "TimeoutCertificate inválido: high_qc_view ({}) >= view ({})",
                    high_qc_view, self.view
                )));
            }
            if *high_qc_view > max_high_qc_view {
                max_high_qc_view = *high_qc_view;
            }
            if !seen_voters.insert(*voter_id) {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "Votante duplicado {} en TimeoutCertificate",
                    voter_id
                )));
            }
            let val_info = validator_set
                .get(voter_id)
                .ok_or(ConsensusTypeError::UnknownValidator(*voter_id))?;
            accumulated_weight = accumulated_weight.checked_add(val_info.weight).ok_or_else(|| {
                ConsensusTypeError::InvalidBlockStructure("Overflow de peso acumulado en TC".into())
            })?;
            to_verify.push((*voter_id, &val_info.public_key, *high_qc_view, sig));
        }

        if !validator_set.has_quorum(accumulated_weight) {
            return Err(ConsensusTypeError::InsufficientQuorum {
                weight: accumulated_weight,
                required: validator_set.quorum_threshold(),
            });
        }

        // Exigir high_qc coherente con el máximo high_qc_view reportado por el quórum (viveza HotStuff)
        if max_high_qc_view > ViewNumber::GENESIS {
            let qc = self.high_qc.as_ref().ok_or_else(|| {
                ConsensusTypeError::InvalidBlockStructure(format!(
                    "TimeoutCertificate omite high_qc obligatorio para max_high_qc_view={}",
                    max_high_qc_view
                ))
            })?;
            if qc.is_genesis() || qc.view < max_high_qc_view || qc.view >= self.view {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "TimeoutCertificate.high_qc.view ({}) viola max_high_qc_view ({}) <= qc.view < view ({})",
                    qc.view, max_high_qc_view, self.view
                )));
            }
            qc.verify(validator_set)?;
        } else if let Some(ref qc) = self.high_qc {
            if qc.view >= self.view {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "TimeoutCertificate.high_qc.view ({}) >= view ({})",
                    qc.view, self.view
                )));
            }
            qc.verify(validator_set)?;
        }

        if to_verify.len() < 4 {
            for (voter_id, pk, high_qc_view, sig) in to_verify {
                let digest = TimeoutVote::compute_digest(self.view, high_qc_view);
                Vote::verify_signature_bytes(pk, sig, digest.as_bytes()).map_err(|e| {
                    ConsensusTypeError::InvalidSignature {
                        voter: voter_id,
                        reason: e,
                    }
                })?;
            }
        } else {
            let view = self.view;
            let max_workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .min(to_verify.len());
            let chunk_size = to_verify.len().div_ceil(max_workers);
            std::thread::scope(|s| {
                let handles: Vec<_> = to_verify
                    .chunks(chunk_size)
                    .map(|chunk| {
                        s.spawn(move || {
                            for &(voter_id, pk, high_qc_view, sig) in chunk {
                                let digest = TimeoutVote::compute_digest(view, high_qc_view);
                                Vote::verify_signature_bytes(pk, sig, digest.as_bytes()).map_err(|e| {
                                    ConsensusTypeError::InvalidSignature {
                                        voter: voter_id,
                                        reason: e,
                                    }
                                })?;
                            }
                            Ok::<(), ConsensusTypeError>(())
                        })
                    })
                    .collect();
                for h in handles {
                    h.join().map_err(|_| {
                        ConsensusTypeError::InvalidBlockStructure(
                            "Fallo de hilo verificando TC".into(),
                        )
                    })??;
                }
                Ok::<(), ConsensusTypeError>(())
            })?;
        }

        Ok(())
    }
}
