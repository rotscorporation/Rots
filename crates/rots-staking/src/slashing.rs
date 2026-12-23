//! Detección de equivocación (doble firma) y ejecución de penalizaciones (slashing).

use rots_consensus_types::{ShardId, ValidatorSet, Vote};
use rots_crypto_hash::Hash512;
use rots_types::Amount;

use super::bond::ValidatorCandidate;
use super::error::StakingError;

/// Prueba criptográfica irrefutable de que un validador firmó dos votos contradictorios en la misma vista BFT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationProof {
    pub validator_id: Hash512,
    pub shard_id: ShardId,
    pub vote1: Vote,
    pub vote2: Vote,
}

impl EquivocationProof {
    /// Construye y verifica formalmente una prueba de equivocación en Shard 0 (Beacon).
    pub fn new(
        vote1: Vote,
        vote2: Vote,
        validator_set: &ValidatorSet,
    ) -> Result<Self, StakingError> {
        Self::new_for_shard(vote1, vote2, validator_set, ShardId::BEACON)
    }

    /// Construye y verifica formalmente una prueba de equivocación para cualquier `shard_id` (A-07).
    pub fn new_for_shard(
        vote1: Vote,
        vote2: Vote,
        validator_set: &ValidatorSet,
        shard_id: ShardId,
    ) -> Result<Self, StakingError> {
        if vote1.voter != vote2.voter {
            return Err(StakingError::InvalidEquivocationProof(
                "Los votos provienen de diferentes validadores".into(),
            ));
        }

        if vote1.view != vote2.view {
            return Err(StakingError::InvalidEquivocationProof(
                "Los votos pertenecen a vistas distintas; no constituye equivocación".into(),
            ));
        }

        if vote1.block_hash == vote2.block_hash && vote1.height == vote2.height {
            return Err(StakingError::InvalidEquivocationProof(
                "Ambos votos son para el mismo bloque y altura; no hay contradicción".into(),
            ));
        }

        vote1.verify_for_shard(validator_set, shard_id).map_err(|e| {
            StakingError::InvalidEquivocationProof(format!(
                "Firma inválida en el primer voto (vote1): {e}"
            ))
        })?;

        vote2.verify_for_shard(validator_set, shard_id).map_err(|e| {
            StakingError::InvalidEquivocationProof(format!(
                "Firma inválida en el segundo voto (vote2): {e}"
            ))
        })?;

        Ok(Self {
            validator_id: vote1.voter,
            shard_id,
            vote1,
            vote2,
        })
    }

    /// Construye y verifica una prueba de equivocación en cualquier `shard_id` directamente contra
    /// la clave pública de un `ValidatorCandidate` del `StakingPool` (permite slashing en Shard 0
    /// de infractores asignados a shards secundarios `1..S-1`, cierra ALTA-02).
    pub fn new_for_candidate_on_shard(
        vote1: Vote,
        vote2: Vote,
        candidate: &ValidatorCandidate,
        shard_id: ShardId,
    ) -> Result<Self, StakingError> {
        if vote1.voter != candidate.validator_id || vote2.voter != candidate.validator_id {
            return Err(StakingError::InvalidEquivocationProof(
                "Los votos no pertenecen al candidato especificado".into(),
            ));
        }
        if vote1.view != vote2.view {
            return Err(StakingError::InvalidEquivocationProof(
                "Los votos pertenecen a vistas distintas; no constituye equivocación".into(),
            ));
        }
        if vote1.block_hash == vote2.block_hash && vote1.height == vote2.height {
            return Err(StakingError::InvalidEquivocationProof(
                "Ambos votos son para el mismo bloque y altura; no hay contradicción".into(),
            ));
        }
        let d1 = vote1.digest_for_shard(shard_id);
        Vote::verify_signature_bytes(&candidate.public_key, &vote1.signature, d1.as_bytes()).map_err(
            |e| StakingError::InvalidEquivocationProof(format!("Firma inválida en vote1: {e}")),
        )?;
        let d2 = vote2.digest_for_shard(shard_id);
        Vote::verify_signature_bytes(&candidate.public_key, &vote2.signature, d2.as_bytes()).map_err(
            |e| StakingError::InvalidEquivocationProof(format!("Firma inválida en vote2: {e}")),
        )?;
        Ok(Self {
            validator_id: candidate.validator_id,
            shard_id,
            vote1,
            vote2,
        })
    }
}

/// Procesador de penalizaciones (slashing) en la máquina de estados de Rots.
pub struct SlashingProcessor;

impl SlashingProcessor {
    /// Porcentaje de penalización por doble firma (100% de los fondos depositados confiscados).
    pub const EQUIVOCATION_SLASH_PERCENT: u64 = 100;

    /// Aplica la penalización sobre un candidato verificando formalmente la prueba de equivocación.
    pub fn process_equivocation(
        candidate: &mut ValidatorCandidate,
        proof: &EquivocationProof,
    ) -> Result<Amount, StakingError> {
        if candidate.validator_id != proof.validator_id {
            return Err(StakingError::CandidateNotFound(proof.validator_id));
        }

        if candidate.status == super::bond::StakeStatus::Slashed {
            return Err(StakingError::CandidateSlashed(candidate.validator_id));
        }
        if candidate.status == super::bond::StakeStatus::Unbonded {
            return Err(StakingError::NotUnbonding(candidate.validator_id));
        }

        // Re-verificación criptográfica e invariantes de equivocación para prevenir slashing por pruebas forjadas
        if proof.vote1.voter != candidate.validator_id || proof.vote2.voter != candidate.validator_id {
            return Err(StakingError::InvalidEquivocationProof(
                "Los votos no pertenecen al candidato especificado".into(),
            ));
        }
        if proof.vote1.view != proof.vote2.view {
            return Err(StakingError::InvalidEquivocationProof(
                "Los votos pertenecen a vistas distintas; no constituye equivocación".into(),
            ));
        }
        if proof.vote1.block_hash == proof.vote2.block_hash
            && proof.vote1.height == proof.vote2.height
        {
            return Err(StakingError::InvalidEquivocationProof(
                "Ambos votos son para el mismo bloque y altura; no hay contradicción".into(),
            ));
        }

        let digest1 = proof.vote1.digest_for_shard(proof.shard_id);
        Vote::verify_signature_bytes(&candidate.public_key, &proof.vote1.signature, digest1.as_bytes()).map_err(
            |e| StakingError::InvalidEquivocationProof(format!("Firma inválida en vote1: {e}")),
        )?;

        let digest2 = proof.vote2.digest_for_shard(proof.shard_id);
        Vote::verify_signature_bytes(&candidate.public_key, &proof.vote2.signature, digest2.as_bytes()).map_err(
            |e| StakingError::InvalidEquivocationProof(format!("Firma inválida en vote2: {e}")),
        )?;

        let penalty = candidate.bonded_amount;
        let slashed = candidate.slash(penalty);

        Ok(slashed)
    }
}
