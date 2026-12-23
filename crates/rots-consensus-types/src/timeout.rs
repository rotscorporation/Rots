//! Votos de expiración (TimeoutVote) y Certificados de Timeout (TC) para View-Change seguro en HotStuff BFT.

use std::collections::HashSet;
use rots_crypto_hash::{hash512_with_domain, Hash512};

use crate::error::ConsensusTypeError;
use crate::qc::QuorumCertificate;
use crate::shard::ShardId;
use crate::validator::ValidatorSet;
use crate::view::ViewNumber;
use crate::vote::Vote;

/// Dominio de separación criptográfica para votos de Timeout BFT (Shard 0 / Monolithic).
pub const DOMAIN_BFT_TIMEOUT: &[u8] = b"ROTS-BFT-TIMEOUT-V1";
/// Dominio de separación criptográfica para votos de Timeout BFT en shards secundarios (`shard_id > 0`).
pub const DOMAIN_BFT_TIMEOUT_SHARD: &[u8] = b"ROTS-BFT-TIMEOUT-VOTE-SHARD-V1";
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
    /// Calcula el digest canónico firmado por un TimeoutVote (Shard 0 / Monolithic).
    pub fn compute_digest(view: ViewNumber, high_qc_view: ViewNumber) -> Hash512 {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&view.as_u64().to_le_bytes());
        buf[8..16].copy_from_slice(&high_qc_view.as_u64().to_le_bytes());
        hash512_with_domain(DOMAIN_BFT_TIMEOUT, &buf)
    }

    /// Calcula el digest canónico de un TimeoutVote vinculado al dominio de `shard_id`.
    /// En `ShardId::BEACON` (`0`) es 100 % idéntico a `compute_digest`.
    pub fn compute_digest_for_shard(
        view: ViewNumber,
        high_qc_view: ViewNumber,
        shard_id: ShardId,
    ) -> Hash512 {
        if shard_id.is_beacon() {
            return Self::compute_digest(view, high_qc_view);
        }
        let mut buf = [0u8; 18];
        buf[0..2].copy_from_slice(&shard_id.as_u16().to_le_bytes());
        buf[2..10].copy_from_slice(&view.as_u64().to_le_bytes());
        buf[10..18].copy_from_slice(&high_qc_view.as_u64().to_le_bytes());
        hash512_with_domain(DOMAIN_BFT_TIMEOUT_SHARD, &buf)
    }

    pub fn digest(&self) -> Hash512 {
        Self::compute_digest(self.view, self.high_qc_view)
    }

    pub fn digest_for_shard(&self, shard_id: ShardId) -> Hash512 {
        Self::compute_digest_for_shard(self.view, self.high_qc_view, shard_id)
    }

    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), ConsensusTypeError> {
        self.verify_for_shard(validator_set, ShardId::BEACON)
    }

    /// Verifica el `TimeoutVote` vinculándolo estrictamente al dominio criptográfico de `shard_id`.
    pub fn verify_for_shard(
        &self,
        validator_set: &ValidatorSet,
        shard_id: ShardId,
    ) -> Result<(), ConsensusTypeError> {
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

        let digest = self.digest_for_shard(shard_id);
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

    /// Verifica que el TC contenga firmas válidas únicas supermayoritarias (> 2/3) para la vista dada (Shard 0 / Monolithic).
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), ConsensusTypeError> {
        self.verify_for_shard(validator_set, ShardId::BEACON)
    }

    /// Verifica el `TimeoutCertificate` vinculándolo estrictamente al dominio criptográfico de `shard_id`.
    pub fn verify_for_shard(
        &self,
        validator_set: &ValidatorSet,
        shard_id: ShardId,
    ) -> Result<(), ConsensusTypeError> {
        self.verify_for_shard_with_high_qc_fallback(validator_set, None, shard_id)?;
        Ok(())
    }

    /// Verifica el `TimeoutCertificate` contra `validator_set` (firmas de timeout), permitiendo que
    /// `self.high_qc` verifique contra `previous_validator_set` en fronteras de cambio de época.
    ///
    /// Retorna `Ok(true)` si `high_qc` verificó con `validator_set` (o es `None`), y `Ok(false)`
    /// si `high_qc` requirió fallback a `previous_validator_set`.
    pub fn verify_for_shard_with_high_qc_fallback(
        &self,
        validator_set: &ValidatorSet,
        previous_validator_set: Option<&ValidatorSet>,
        shard_id: ShardId,
    ) -> Result<bool, ConsensusTypeError> {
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

        // Exigir high_qc coherente con el máximo high_qc_view reportado por el quórum (viveza HotStuff).
        // En la primera vista de una nueva época, las firmas del TC pertenecen al comité actual mientras
        // `high_qc` puede haber sido certificado por el comité saliente (`previous_validator_set`).
        let mut high_qc_verified_with_current = true;
        let verify_high_qc = |qc: &QuorumCertificate| -> Result<bool, ConsensusTypeError> {
            match qc.verify_for_shard(validator_set, shard_id) {
                Ok(()) => Ok(true),
                Err(err) => {
                    if let Some(prev_set) = previous_validator_set {
                        qc.verify_for_shard(prev_set, shard_id).map_err(|_| err)?;
                        Ok(false)
                    } else {
                        Err(err)
                    }
                }
            }
        };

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
            high_qc_verified_with_current = verify_high_qc(qc)?;
        } else if let Some(ref qc) = self.high_qc {
            if qc.view >= self.view {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "TimeoutCertificate.high_qc.view ({}) >= view ({})",
                    qc.view, self.view
                )));
            }
            high_qc_verified_with_current = verify_high_qc(qc)?;
        }

        if to_verify.len() < 4 {
            for (voter_id, pk, high_qc_view, sig) in to_verify {
                let digest =
                    TimeoutVote::compute_digest_for_shard(self.view, high_qc_view, shard_id);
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
                let mut handles = Vec::new();
                let mut fallback_chunks = Vec::new();
                for chunk in to_verify.chunks(chunk_size) {
                    match std::thread::Builder::new().spawn_scoped(s, move || {
                        for &(voter_id, pk, high_qc_view, sig) in chunk {
                            let digest = TimeoutVote::compute_digest_for_shard(
                                view,
                                high_qc_view,
                                shard_id,
                            );
                            Vote::verify_signature_bytes(pk, sig, digest.as_bytes()).map_err(|e| {
                                ConsensusTypeError::InvalidSignature {
                                    voter: voter_id,
                                    reason: e,
                                }
                            })?;
                        }
                        Ok::<(), ConsensusTypeError>(())
                    }) {
                        Ok(h) => handles.push(h),
                        Err(_) => fallback_chunks.push(chunk),
                    }
                }
                // AUD9-M01: Fallback secuencial si el SO niega creación de hilos (EAGAIN), evitando panic! remoto.
                for chunk in fallback_chunks {
                    for &(voter_id, pk, high_qc_view, sig) in chunk {
                        let digest = TimeoutVote::compute_digest_for_shard(
                            view,
                            high_qc_view,
                            shard_id,
                        );
                        Vote::verify_signature_bytes(pk, sig, digest.as_bytes()).map_err(|e| {
                            ConsensusTypeError::InvalidSignature {
                                voter: voter_id,
                                reason: e,
                            }
                        })?;
                    }
                }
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

        Ok(high_qc_verified_with_current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validator::ValidatorInfo;
    use rots_crypto_hash::hash512;
    use rots_crypto_pqc::{Falcon1024KeyPair, PqcSignature};

    #[test]
    fn test_timeout_vote_and_certificate_cross_shard_replay_rejected() {
        let mut kps = Vec::new();
        let mut infos = Vec::new();
        for _ in 0..4 {
            let kp = Falcon1024KeyPair::generate().unwrap();
            let pk = kp.public_key().as_bytes().to_vec();
            let vid = hash512(&pk);
            infos.push(ValidatorInfo {
                validator_id: vid,
                public_key: pk,
                weight: 100,
            });
            kps.push((vid, kp));
        }
        let vs = ValidatorSet::new(infos).unwrap();
        let view = ViewNumber::new(5);
        let hq = ViewNumber::GENESIS;

        // Firmar TimeoutVote para ShardId(0) y verificar rechazo en ShardId(1)
        let d0 = TimeoutVote::compute_digest_for_shard(view, hq, ShardId(0));
        let sig0 = kps[0].1.sign(d0.as_bytes()).unwrap();
        let tv0 = TimeoutVote {
            view,
            voter_id: kps[0].0,
            high_qc_view: hq,
            signature: sig0.to_bytes(),
        };
        tv0.verify_for_shard(&vs, ShardId(0)).expect("válido en Shard 0");
        assert!(tv0.verify_for_shard(&vs, ShardId(1)).is_err());

        // Construir TimeoutCertificate para ShardId(1) y verificar rechazo en ShardId(0) y ShardId(2)
        let d1 = TimeoutVote::compute_digest_for_shard(view, hq, ShardId(1));
        let mut sigs1 = Vec::new();
        for (vid, kp) in kps.iter().take(3) {
            let s = kp.sign(d1.as_bytes()).unwrap();
            sigs1.push((*vid, hq, s.to_bytes()));
        }
        let tc1 = TimeoutCertificate {
            view,
            signatures: sigs1,
            high_qc: None,
        };
        tc1.verify_for_shard(&vs, ShardId(1)).expect("TC válido en Shard 1");
        assert!(tc1.verify_for_shard(&vs, ShardId(0)).is_err());
        assert!(tc1.verify_for_shard(&vs, ShardId(2)).is_err());
    }
}
