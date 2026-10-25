//! Pool central de Staking dinámico para la red pública Rots.

use std::collections::HashMap;

use rots_consensus_types::ValidatorSet;
use rots_crypto_hash::Hash512;
use rots_types::Amount;

use super::beacon::RandomBeacon;
use super::bond::{StakeStatus, ValidatorCandidate, MINIMUM_VALIDATOR_STAKE};
use super::election::StakeWeightedElection;
use super::epoch::{EpochNumber, EpochSchedule};
use super::error::StakingError;
use super::slashing::{EquivocationProof, SlashingProcessor};

/// Orquestador central de staking, candidatos y transiciones de época.
#[derive(Clone, Debug)]
pub struct StakingPool {
    candidates: HashMap<Hash512, ValidatorCandidate>,
    schedule: EpochSchedule,
    current_epoch: EpochNumber,
    active_committee: ValidatorSet,
    total_slashed: Amount,
}

impl StakingPool {
    /// Inicializa un nuevo pool con un comité fundacional activo.
    pub fn new(initial_committee: ValidatorSet, schedule: EpochSchedule) -> Self {
        let mut candidates = HashMap::new();

        for val in initial_committee.validators() {
            let candidate = ValidatorCandidate::new(
                val.validator_id,
                val.public_key.clone(),
                MINIMUM_VALIDATOR_STAKE,
                0,
            );
            candidates.insert(val.validator_id, candidate);
        }

        Self {
            candidates,
            schedule,
            current_epoch: EpochNumber::GENESIS,
            active_committee: initial_committee,
            total_slashed: Amount::ZERO,
        }
    }

    /// Registra un nuevo candidato a validador depositando los tokens en garantía.
    pub fn register_candidate(
        &mut self,
        validator_id: Hash512,
        public_key: Vec<u8>,
        amount: Amount,
        current_block: u64,
    ) -> Result<(), StakingError> {
        if amount < MINIMUM_VALIDATOR_STAKE {
            return Err(StakingError::InsufficientStake {
                provided: amount,
                required: MINIMUM_VALIDATOR_STAKE,
            });
        }

        if let Some(existing) = self.candidates.get(&validator_id) {
            if existing.status != StakeStatus::Unbonded {
                return Err(StakingError::CandidateAlreadyExists(validator_id));
            }
        }

        let candidate = ValidatorCandidate::new(validator_id, public_key, amount, current_block);
        self.candidates.insert(validator_id, candidate);
        Ok(())
    }

    /// Incrementa el stake depositado de un candidato existente.
    pub fn add_stake(&mut self, validator_id: &Hash512, amount: Amount) -> Result<Amount, StakingError> {
        let candidate = self
            .candidates
            .get_mut(validator_id)
            .ok_or(StakingError::CandidateNotFound(*validator_id))?;

        if candidate.status == StakeStatus::Slashed {
            return Err(StakingError::CandidateSlashed(*validator_id));
        }

        let new_bonded = candidate
            .bonded_amount
            .checked_add(amount)
            .map_err(|_| StakingError::ArithmeticOverflow)?;

        candidate.bonded_amount = new_bonded;

        Ok(new_bonded)
    }

    /// Inicia el proceso de retiro de fondos (unbonding).
    pub fn start_unbonding(&mut self, validator_id: &Hash512, current_block: u64) -> Result<(), StakingError> {
        let candidate = self
            .candidates
            .get_mut(validator_id)
            .ok_or(StakingError::CandidateNotFound(*validator_id))?;

        if candidate.status == StakeStatus::Slashed {
            return Err(StakingError::CandidateSlashed(*validator_id));
        }

        if matches!(candidate.status, StakeStatus::Unbonding { .. }) {
            return Err(StakingError::UnbondingAlreadyPending(*validator_id));
        }

        if candidate.status == StakeStatus::Unbonded {
            return Err(StakingError::NotUnbonding(*validator_id));
        }

        candidate.begin_unbonding(current_block);
        Ok(())
    }

    /// Retira los fondos liberados una vez finalizado el periodo de enfriamiento.
    pub fn withdraw_unbonded(&mut self, validator_id: &Hash512, current_block: u64) -> Result<Amount, StakingError> {
        let candidate = self
            .candidates
            .get_mut(validator_id)
            .ok_or(StakingError::CandidateNotFound(*validator_id))?;

        match candidate.status {
            StakeStatus::Unbonding { release_block } => {
                if current_block < release_block {
                    return Err(StakingError::UnbondingNotMatured {
                        current_block,
                        release_block,
                    });
                }
                let amount = candidate.bonded_amount;
                candidate.bonded_amount = Amount::ZERO;
                candidate.status = StakeStatus::Unbonded;
                Ok(amount)
            }
            _ => Err(StakingError::NotUnbonding(*validator_id)),
        }
    }

    /// Elimina definitivamente del pool un candidato que ya haya completado su retiro (`Unbonded`)
    /// o haya sido penalizado (`Slashed`), tras la confirmación de las operaciones asociadas.
    pub fn remove_candidate(&mut self, validator_id: &Hash512) -> Result<ValidatorCandidate, StakingError> {
        let candidate = self
            .candidates
            .get(validator_id)
            .ok_or(StakingError::CandidateNotFound(*validator_id))?;

        match candidate.status {
            StakeStatus::Unbonded | StakeStatus::Slashed => {
                Ok(self.candidates.remove(validator_id).expect("candidate exists"))
            }
            _ => Err(StakingError::NotUnbonding(*validator_id)),
        }
    }

    /// Procesa una prueba irrefutable de doble firma y penaliza al infractor.
    pub fn slash_equivocation(&mut self, proof: &EquivocationProof) -> Result<Amount, StakingError> {
        let candidate = self
            .candidates
            .get_mut(&proof.validator_id)
            .ok_or(StakingError::CandidateNotFound(proof.validator_id))?;

        let slashed = SlashingProcessor::process_equivocation(candidate, proof)?;
        self.total_slashed = self
            .total_slashed
            .checked_add(slashed)
            .map_err(|_| StakingError::ArithmeticOverflow)?;
        Ok(slashed)
    }

    /// Ejecuta la transición de época determinista si se alcanza la frontera de época.
    pub fn try_epoch_transition(
        &mut self,
        current_height: rots_types::BlockHeight,
        committed_block_hashes: &[Hash512],
        target_committee_size: usize,
    ) -> Result<Option<&ValidatorSet>, StakingError> {
        if !self.schedule.is_epoch_boundary(current_height) {
            return Ok(None);
        }

        let next_epoch = self.current_epoch.next();
        let seed = RandomBeacon::compute_epoch_seed(next_epoch, committed_block_hashes);

        let candidate_list: Vec<ValidatorCandidate> = self.candidates.values().cloned().collect();
        let new_committee = StakeWeightedElection::elect_committee(
            &candidate_list,
            &seed,
            target_committee_size,
        )?;

        self.current_epoch = next_epoch;
        self.active_committee = new_committee;

        Ok(Some(&self.active_committee))
    }

    /// Retorna el comité de validadores actualmente activo en BFT.
    #[inline]
    pub fn active_committee(&self) -> &ValidatorSet {
        &self.active_committee
    }

    /// Retorna la época actual.
    #[inline]
    pub fn current_epoch(&self) -> EpochNumber {
        self.current_epoch
    }

    /// Retorna la suma total de tokens en garantía de todos los candidatos activos.
    pub fn total_bonded_stake(&self) -> Amount {
        let mut total = Amount::ZERO;
        for c in self.candidates.values() {
            if c.is_eligible() {
                total = total.checked_add(c.bonded_amount).unwrap_or(total);
            }
        }
        total
    }

    /// Retorna la lista de todos los candidatos registrados.
    pub fn all_candidates(&self) -> Vec<ValidatorCandidate> {
        self.candidates.values().cloned().collect()
    }

    /// Retorna la cantidad acumulada de tokens confiscados por penalizaciones (slashing).
    #[inline]
    pub fn total_slashed(&self) -> Amount {
        self.total_slashed
    }

    /// Extrae los tokens penalizados acumulados para transferirlos a la reserva de emisión reciclada.
    pub fn take_slashed_for_recycling(&mut self) -> Amount {
        let amount = self.total_slashed;
        self.total_slashed = Amount::ZERO;
        amount
    }
}
