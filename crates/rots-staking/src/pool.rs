//! Pool central de Staking dinámico para la red pública Rots.

use std::collections::{BTreeMap, HashMap};

use rots_consensus_types::{ValidatorInfo, ValidatorSet};
use rots_crypto_hash::{Blake3XofHasher, Hash512};
use rots_types::{Amount, U256};

/// Dominio de separación para la raíz criptográfica de estado de `StakingPool`.
pub const DOMAIN_STAKING_STATE_ROOT: &[u8] = b"ROTS-STAKING-STATE-ROOT-V1";

use super::beacon::RandomBeacon;
use super::bond::{
    DelegationEntry, StakeStatus, UnbondingDelegation, ValidatorCandidate, MAX_COMMISSION_BPS,
    MINIMUM_DELEGATION_STAKE, MINIMUM_VALIDATOR_STAKE, UNBONDING_PERIOD_BLOCKS,
};
use super::election::StakeWeightedElection;
use super::epoch::{EpochNumber, EpochSchedule};
use super::error::StakingError;
use super::slashing::{EquivocationProof, SlashingProcessor};

/// Orquestador central de staking, candidatos, delegaciones, recompensas y transiciones de época.
#[derive(Clone, Debug)]
pub struct StakingPool {
    candidates: HashMap<Hash512, ValidatorCandidate>,
    unbonding_by_release: BTreeMap<u64, Vec<Hash512>>,
    delegations: HashMap<(Hash512, Hash512), DelegationEntry>,
    unbonding_delegations: Vec<UnbondingDelegation>,
    schedule: EpochSchedule,
    current_epoch: EpochNumber,
    active_committee: ValidatorSet,
    total_slashed: Amount,
    recyclable_slashed: Amount,
    total_rewards_distributed: Amount,
}

impl StakingPool {
    /// Inicializa un nuevo pool con un comité fundacional activo respetando sus pesos iniciales.
    /// El stake fundacional de génesis queda marcado como no retirable ni reciclable (C-STK-02).
    pub fn new(initial_committee: ValidatorSet, schedule: EpochSchedule) -> Self {
        let mut candidates = HashMap::new();

        for val in initial_committee.validators() {
            let stake = MINIMUM_VALIDATOR_STAKE
                .checked_mul(val.weight.max(1) as u128)
                .unwrap_or(MINIMUM_VALIDATOR_STAKE);
            let candidate = ValidatorCandidate::new_genesis_foundational(
                val.validator_id,
                val.public_key.clone(),
                stake,
            );
            candidates.insert(val.validator_id, candidate);
        }

        Self {
            candidates,
            unbonding_by_release: BTreeMap::new(),
            delegations: HashMap::new(),
            unbonding_delegations: Vec::new(),
            schedule,
            current_epoch: EpochNumber::GENESIS,
            active_committee: initial_committee,
            total_slashed: Amount::ZERO,
            recyclable_slashed: Amount::ZERO,
            total_rewards_distributed: Amount::ZERO,
        }
    }

    /// Reconstruye un `StakingPool` desde estado persistido en disco (compatible con V1).
    pub fn from_state(
        candidates: Vec<ValidatorCandidate>,
        schedule: EpochSchedule,
        current_epoch: EpochNumber,
        active_committee: ValidatorSet,
        total_slashed: Amount,
    ) -> Self {
        Self::from_full_state(
            candidates,
            Vec::new(),
            Vec::new(),
            schedule,
            current_epoch,
            active_committee,
            total_slashed,
            Amount::ZERO,
        )
    }

    /// Reconstruye un `StakingPool` completo (incluyendo delegaciones y recompensas) desde disco.
    #[allow(clippy::too_many_arguments)]
    pub fn from_full_state(
        candidates: Vec<ValidatorCandidate>,
        delegations: Vec<DelegationEntry>,
        unbonding_delegations: Vec<UnbondingDelegation>,
        schedule: EpochSchedule,
        current_epoch: EpochNumber,
        active_committee: ValidatorSet,
        total_slashed: Amount,
        total_rewards_distributed: Amount,
    ) -> Self {
        let mut map = HashMap::with_capacity(candidates.len());
        let mut unbonding_by_release: BTreeMap<u64, Vec<Hash512>> = BTreeMap::new();
        for c in candidates {
            if let StakeStatus::Unbonding { release_block } = c.status {
                unbonding_by_release
                    .entry(release_block)
                    .or_default()
                    .push(c.validator_id);
            }
            map.insert(c.validator_id, c);
        }
        let mut del_map = HashMap::with_capacity(delegations.len());
        for d in delegations {
            del_map.insert((d.delegator, d.validator_id), d);
        }
        Self {
            candidates: map,
            unbonding_by_release,
            delegations: del_map,
            unbonding_delegations,
            schedule,
            current_epoch,
            active_committee,
            total_slashed,
            recyclable_slashed: Amount::ZERO,
            total_rewards_distributed,
        }
    }

    /// Reconstruye un `StakingPool` completo incluyendo saldo confiscado pendiente de reciclar (V3).
    #[allow(clippy::too_many_arguments)]
    pub fn from_full_state_v3(
        candidates: Vec<ValidatorCandidate>,
        delegations: Vec<DelegationEntry>,
        unbonding_delegations: Vec<UnbondingDelegation>,
        schedule: EpochSchedule,
        current_epoch: EpochNumber,
        active_committee: ValidatorSet,
        total_slashed: Amount,
        recyclable_slashed: Amount,
        total_rewards_distributed: Amount,
    ) -> Self {
        let mut pool = Self::from_full_state(
            candidates,
            delegations,
            unbonding_delegations,
            schedule,
            current_epoch,
            active_committee,
            total_slashed,
            total_rewards_distributed,
        );
        pool.recyclable_slashed = recyclable_slashed;
        pool
    }

    /// Valida sin mutar estado si un depósito on-chain a la dirección de reserva sería aceptado
    /// (cierra C-STK-02: impide quemar depósitos rechazados antes de incluir la TX en un bloque).
    pub fn validate_stake_deposit(
        &self,
        public_key: &[u8],
        amount: Amount,
    ) -> Result<(), StakingError> {
        if public_key.is_empty() {
            return Err(StakingError::InvalidCommittee(
                "Depósito de staking sin clave pública válida".into(),
            ));
        }
        let validator_id = rots_crypto_hash::hash512(public_key);
        if let Some(candidate) = self.candidates.get(&validator_id) {
            match candidate.status {
                StakeStatus::Active => {
                    candidate
                        .bonded_amount
                        .checked_add(amount)
                        .map_err(|_| StakingError::ArithmeticOverflow)?;
                    Ok(())
                }
                StakeStatus::Slashed => Err(StakingError::CandidateSlashed(validator_id)),
                StakeStatus::Unbonding { .. } => {
                    Err(StakingError::UnbondingAlreadyPending(validator_id))
                }
                StakeStatus::Unbonded => {
                    if amount < MINIMUM_VALIDATOR_STAKE {
                        Err(StakingError::InsufficientStake {
                            provided: amount,
                            required: MINIMUM_VALIDATOR_STAKE,
                        })
                    } else {
                        Ok(())
                    }
                }
            }
        } else if amount < MINIMUM_VALIDATOR_STAKE {
            Err(StakingError::InsufficientStake {
                provided: amount,
                required: MINIMUM_VALIDATOR_STAKE,
            })
        } else {
            Ok(())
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

        if public_key.is_empty() || rots_crypto_hash::hash512(&public_key) != validator_id {
            return Err(StakingError::InvalidCommittee(
                "La clave pública del candidato está vacía o no coincide con validator_id".into(),
            ));
        }

        if let Some(existing) = self.candidates.get_mut(&validator_id) {
            if existing.status == StakeStatus::Slashed {
                return Err(StakingError::CandidateSlashed(validator_id));
            }
            if existing.status != StakeStatus::Unbonded {
                return Err(StakingError::CandidateAlreadyExists(validator_id));
            }
            // Preservar `delegated_amount`, `pending_rewards` y `commission_bps` al reactivar
            // un candidato `Unbonded` para impedir desincronización de delegaciones e inflación (AUD4-C02).
            existing.public_key = public_key;
            existing.bonded_amount = amount;
            existing.genesis_non_withdrawable_stake = Amount::ZERO;
            existing.status = StakeStatus::Active;
            existing.registered_at_block = current_block;
            return Ok(());
        }

        let candidate = ValidatorCandidate::new(validator_id, public_key, amount, current_block);
        self.candidates.insert(validator_id, candidate);
        Ok(())
    }

    /// Procesa un depósito on-chain de staking recibido en la dirección de reserva.
    /// Si el candidato ya existe, incrementa su depósito (add_stake); si no existe o estaba desvinculado,
    /// lo registra como nuevo candidato si cumple con el monto mínimo.
    pub fn process_stake_deposit(
        &mut self,
        public_key: Vec<u8>,
        amount: Amount,
        current_block: u64,
    ) -> Result<(), StakingError> {
        let validator_id = rots_crypto_hash::hash512(&public_key);
        if let Some(candidate) = self.candidates.get_mut(&validator_id) {
            if candidate.status == StakeStatus::Slashed {
                return Err(StakingError::CandidateSlashed(validator_id));
            }
            if candidate.status == StakeStatus::Unbonded {
                if amount < MINIMUM_VALIDATOR_STAKE {
                    return Err(StakingError::InsufficientStake {
                        provided: amount,
                        required: MINIMUM_VALIDATOR_STAKE,
                    });
                }
                // Preservar `delegated_amount`, `pending_rewards` y `commission_bps` (AUD4-C02).
                candidate.public_key = public_key;
                candidate.bonded_amount = amount;
                candidate.genesis_non_withdrawable_stake = Amount::ZERO;
                candidate.status = StakeStatus::Active;
                candidate.registered_at_block = current_block;
                return Ok(());
            }
            self.add_stake(&validator_id, amount)?;
        } else {
            self.register_candidate(validator_id, public_key, amount, current_block)?;
        }
        Ok(())
    }

    /// Incrementa el stake depositado de un candidato existente.
    pub fn add_stake(
        &mut self,
        validator_id: &Hash512,
        amount: Amount,
    ) -> Result<Amount, StakingError> {
        let candidate = self
            .candidates
            .get_mut(validator_id)
            .ok_or(StakingError::CandidateNotFound(*validator_id))?;

        match candidate.status {
            StakeStatus::Active => {}
            StakeStatus::Slashed => return Err(StakingError::CandidateSlashed(*validator_id)),
            StakeStatus::Unbonding { .. } => {
                return Err(StakingError::UnbondingAlreadyPending(*validator_id))
            }
            StakeStatus::Unbonded => return Err(StakingError::NotUnbonding(*validator_id)),
        }

        let new_bonded = candidate
            .bonded_amount
            .checked_add(amount)
            .map_err(|_| StakingError::ArithmeticOverflow)?;

        candidate.bonded_amount = new_bonded;

        Ok(new_bonded)
    }

    /// Configura la tasa de comisión (en puntos básicos, 0..=10_000) de un validador activo.
    pub fn set_commission_rate(
        &mut self,
        validator_id: &Hash512,
        commission_bps: u16,
    ) -> Result<(), StakingError> {
        if commission_bps > MAX_COMMISSION_BPS {
            return Err(StakingError::InvalidCommissionRate(commission_bps));
        }
        let candidate = self
            .candidates
            .get_mut(validator_id)
            .ok_or(StakingError::CandidateNotFound(*validator_id))?;
        if candidate.status == StakeStatus::Slashed {
            return Err(StakingError::CandidateSlashed(*validator_id));
        }
        candidate.commission_bps = commission_bps;
        Ok(())
    }

    /// Inicia el proceso de retiro de fondos (unbonding) exigiendo un mínimo de validadores activos.
    pub fn start_unbonding_guarded(
        &mut self,
        validator_id: &Hash512,
        current_block: u64,
        min_active_validators: usize,
    ) -> Result<(), StakingError> {
        let active_count = self.candidates.values().filter(|c| c.is_eligible()).count();
        let candidate = self
            .candidates
            .get(validator_id)
            .ok_or(StakingError::CandidateNotFound(*validator_id))?;

        match candidate.status {
            StakeStatus::Active => {}
            StakeStatus::Slashed => return Err(StakingError::CandidateSlashed(*validator_id)),
            StakeStatus::Unbonding { .. } => {
                return Err(StakingError::UnbondingAlreadyPending(*validator_id))
            }
            StakeStatus::Unbonded => return Err(StakingError::NotUnbonding(*validator_id)),
        }

        if active_count <= min_active_validators {
            return Err(StakingError::InsufficientActiveValidators {
                active: active_count.saturating_sub(1),
                minimum_required: min_active_validators,
            });
        }

        let cand_mut = self
            .candidates
            .get_mut(validator_id)
            .ok_or(StakingError::CandidateNotFound(*validator_id))?;
        cand_mut.begin_unbonding(current_block);
        if let StakeStatus::Unbonding { release_block } = cand_mut.status {
            self.unbonding_by_release
                .entry(release_block)
                .or_default()
                .push(*validator_id);
        }
        Ok(())
    }

    /// Inicia el proceso de retiro de fondos (unbonding), impidiendo caer por debajo del mínimo BFT (4 validadores).
    pub fn start_unbonding(
        &mut self,
        validator_id: &Hash512,
        current_block: u64,
    ) -> Result<(), StakingError> {
        self.start_unbonding_guarded(validator_id, current_block, 4)
    }

    /// Retira los fondos liberados una vez finalizado el periodo de enfriamiento.
    pub fn withdraw_unbonded(
        &mut self,
        validator_id: &Hash512,
        current_block: u64,
    ) -> Result<Amount, StakingError> {
        let (amount, release_block) = {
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
                    let amount = candidate.withdrawable_bonded_amount();
                    candidate.bonded_amount = Amount::ZERO;
                    candidate.genesis_non_withdrawable_stake = Amount::ZERO;
                    candidate.status = StakeStatus::Unbonded;
                    (amount, release_block)
                }
                _ => return Err(StakingError::NotUnbonding(*validator_id)),
            }
        };
        // Limpiar índice `unbonding_by_release` para evitar estado residual (AUD4-M05)
        if let Some(ids) = self.unbonding_by_release.get_mut(&release_block) {
            ids.retain(|id| id != validator_id);
            if ids.is_empty() {
                self.unbonding_by_release.remove(&release_block);
            }
        }
        Ok(amount)
    }

    /// Elimina del registro un candidato que ya completó su retiro (`Unbonded`).
    /// PROHIBIDO eliminar candidatos `Slashed` o candidatos que aún conserven delegaciones/recompensas pendientes.
    pub fn remove_candidate(
        &mut self,
        validator_id: &Hash512,
    ) -> Result<ValidatorCandidate, StakingError> {
        let candidate = self
            .candidates
            .get(validator_id)
            .ok_or(StakingError::CandidateNotFound(*validator_id))?;

        match candidate.status {
            StakeStatus::Unbonded => {
                let has_active_delegations = !candidate.delegated_amount.is_zero()
                    || !candidate.pending_rewards.is_zero()
                    || self
                        .delegations
                        .iter()
                        .any(|((_, vid), e)| vid == validator_id && (!e.amount.is_zero() || !e.pending_rewards.is_zero()))
                    || self
                        .unbonding_delegations
                        .iter()
                        .any(|u| &u.validator_id == validator_id && !u.amount.is_zero());
                if has_active_delegations {
                    return Err(StakingError::InvalidCommittee(
                        "No se puede eliminar un candidato Unbonded con delegaciones o recompensas pendientes".into(),
                    ));
                }
                Ok(self.candidates.remove(validator_id).expect("candidate exists"))
            }
            StakeStatus::Slashed => Err(StakingError::CandidateSlashed(*validator_id)),
            _ => Err(StakingError::NotUnbonding(*validator_id)),
        }
    }

    /// Delega tokens ROTS a un validador activo, aumentando su poder de voto efectivo en futuras épocas.
    pub fn delegate(
        &mut self,
        delegator: Hash512,
        validator_id: &Hash512,
        amount: Amount,
    ) -> Result<Amount, StakingError> {
        if amount < MINIMUM_DELEGATION_STAKE {
            return Err(StakingError::InsufficientStake {
                provided: amount,
                required: MINIMUM_DELEGATION_STAKE,
            });
        }

        let candidate = self
            .candidates
            .get_mut(validator_id)
            .ok_or(StakingError::CandidateNotFound(*validator_id))?;

        match candidate.status {
            StakeStatus::Active => {}
            StakeStatus::Slashed => return Err(StakingError::CandidateSlashed(*validator_id)),
            StakeStatus::Unbonding { .. } => {
                return Err(StakingError::UnbondingAlreadyPending(*validator_id))
            }
            StakeStatus::Unbonded => return Err(StakingError::NotUnbonding(*validator_id)),
        }

        let new_total_delegated = candidate
            .delegated_amount
            .checked_add(amount)
            .map_err(|_| StakingError::ArithmeticOverflow)?;

        let entry = self
            .delegations
            .entry((delegator, *validator_id))
            .or_insert_with(|| DelegationEntry {
                delegator,
                validator_id: *validator_id,
                amount: Amount::ZERO,
                pending_rewards: Amount::ZERO,
            });
        let new_entry_amount = entry
            .amount
            .checked_add(amount)
            .map_err(|_| StakingError::ArithmeticOverflow)?;

        entry.amount = new_entry_amount;
        candidate.delegated_amount = new_total_delegated;
        Ok(new_entry_amount)
    }

    /// Inicia el retiro (unbonding) parcial o total de una delegación, sujeto a enfriamiento y slashing.
    pub fn undelegate(
        &mut self,
        delegator: Hash512,
        validator_id: &Hash512,
        amount: Amount,
        current_block: u64,
    ) -> Result<u64, StakingError> {
        if amount.is_zero() {
            return Err(StakingError::InvalidAmount);
        }

        let candidate = self
            .candidates
            .get_mut(validator_id)
            .ok_or(StakingError::CandidateNotFound(*validator_id))?;
        if candidate.status == StakeStatus::Slashed {
            return Err(StakingError::CandidateSlashed(*validator_id));
        }

        let key = (delegator, *validator_id);
        let entry = self
            .delegations
            .get_mut(&key)
            .ok_or(StakingError::DelegationNotFound {
                delegator,
                validator_id: *validator_id,
            })?;

        if amount > entry.amount {
            return Err(StakingError::InvalidAmount);
        }

        let remaining_after = entry
            .amount
            .checked_sub(amount)
            .map_err(|_| StakingError::ArithmeticOverflow)?;
        // R2-M06: Impedir fragmentación por polvo (1 Allianz) en unbonding_delegations.
        // En retiros parciales, tanto el monto retirado como el saldo remanente deben cumplir el mínimo.
        if !remaining_after.is_zero()
            && (amount < MINIMUM_DELEGATION_STAKE || remaining_after < MINIMUM_DELEGATION_STAKE)
        {
            return Err(StakingError::InvalidAmount);
        }

        let release_block = current_block.saturating_add(UNBONDING_PERIOD_BLOCKS);
        const MAX_UNBONDING_ENTRIES_PER_DELEGATION: usize = 8;

        // AUD9-M13: Pre-validar todas las operaciones aritméticas ANTES de mutar estado para atomicidad total.
        let new_candidate_delegated = candidate
            .delegated_amount
            .checked_sub(amount)
            .map_err(|_| StakingError::ArithmeticOverflow)?;
        let existing_idx_and_new_amount = if let Some((idx, existing)) = self
            .unbonding_delegations
            .iter()
            .enumerate()
            .find(|(_, u)| {
                u.delegator == delegator
                    && u.validator_id == *validator_id
                    && u.release_block == release_block
            })
        {
            let summed = existing
                .amount
                .checked_add(amount)
                .map_err(|_| StakingError::ArithmeticOverflow)?;
            Some((idx, summed))
        } else {
            let active_entries = self
                .unbonding_delegations
                .iter()
                .filter(|u| u.delegator == delegator && u.validator_id == *validator_id)
                .count();
            if active_entries >= MAX_UNBONDING_ENTRIES_PER_DELEGATION {
                return Err(StakingError::InvalidAmount);
            }
            None
        };

        // Todas las validaciones pasaron: comprometer mutaciones atómicamente (sin `?` intermedios).
        entry.amount = remaining_after;
        candidate.delegated_amount = new_candidate_delegated;

        if entry.amount.is_zero() && entry.pending_rewards.is_zero() {
            self.delegations.remove(&key);
        }

        if let Some((idx, summed)) = existing_idx_and_new_amount {
            self.unbonding_delegations[idx].amount = summed;
        } else {
            self.unbonding_delegations.push(UnbondingDelegation {
                delegator,
                validator_id: *validator_id,
                amount,
                release_block,
            });
        }

        Ok(release_block)
    }

    /// Libera de forma determinista las delegaciones cuyo periodo de enfriamiento haya madurado.
    pub fn process_mature_delegation_unbondings(
        &mut self,
        current_block: u64,
    ) -> Vec<(Hash512, Amount)> {
        let mut released = Vec::new();
        let mut remaining = Vec::with_capacity(self.unbonding_delegations.len());

        for entry in self.unbonding_delegations.drain(..) {
            if current_block >= entry.release_block && !entry.amount.is_zero() {
                released.push((entry.delegator, entry.validator_id, entry.release_block, entry.amount));
            } else {
                remaining.push(entry);
            }
        }
        self.unbonding_delegations = remaining;

        released.sort_unstable_by(|a, b| {
            a.0.as_bytes()
                .cmp(b.0.as_bytes())
                .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
                .then_with(|| a.2.cmp(&b.2))
        });

        released.into_iter().map(|(del, _, _, amt)| (del, amt)).collect()
    }

    /// Distribuye deterministamente la recompensa de un bloque entre el validador (auto-stake + comisión)
    /// y sus delegadores activos en proporción exacta al stake, conservando hasta el último Allianz.
    /// Retorna `(recompensa_validador, suma_recompensas_delegadores)`.
    pub fn distribute_block_reward(
        &mut self,
        validator_id: &Hash512,
        total_reward: Amount,
    ) -> Result<(Amount, Amount), StakingError> {
        if total_reward.is_zero() {
            return Ok((Amount::ZERO, Amount::ZERO));
        }

        let (bonded, delegated, commission_bps) = {
            let cand = self
                .candidates
                .get(validator_id)
                .ok_or(StakingError::CandidateNotFound(*validator_id))?;
            if cand.status == StakeStatus::Slashed {
                return Err(StakingError::CandidateSlashed(*validator_id));
            }
            (cand.bonded_amount, cand.delegated_amount, cand.commission_bps)
        };

        let effective = bonded
            .checked_add(delegated)
            .map_err(|_| StakingError::ArithmeticOverflow)?;

        if delegated.is_zero() || effective.is_zero() {
            let new_cand_rewards = {
                let cand = self.candidates.get(validator_id).expect("exists");
                cand.pending_rewards
                    .checked_add(total_reward)
                    .map_err(|_| StakingError::ArithmeticOverflow)?
            };
            let new_total_dist = self
                .total_rewards_distributed
                .checked_add(total_reward)
                .map_err(|_| StakingError::ArithmeticOverflow)?;
            let cand = self.candidates.get_mut(validator_id).expect("exists");
            cand.pending_rewards = new_cand_rewards;
            self.total_rewards_distributed = new_total_dist;
            return Ok((total_reward, Amount::ZERO));
        }

        // self_share = floor(total_reward * bonded / effective)
        let reward_u128 = total_reward.as_atomic();
        let self_share_u128 = U256::from_mul_u128(reward_u128, bonded.as_atomic())
            .div_u128(effective.as_atomic())
            .map(|q| q.low)
            .unwrap_or(0);
        let deleg_gross_u128 = reward_u128.saturating_sub(self_share_u128);

        // commission = floor(deleg_gross * commission_bps / 10_000)
        let commission_u128 = U256::from_mul_u128(deleg_gross_u128, commission_bps as u128)
            .div_u128(MAX_COMMISSION_BPS as u128)
            .map(|q| q.low)
            .unwrap_or(0);
        let deleg_net_u128 = deleg_gross_u128.saturating_sub(commission_u128);

        // Ordenar delegadores deterministamente
        let mut del_keys: Vec<(Hash512, Hash512)> = self
            .delegations
            .iter()
            .filter(|((_, vid), e)| vid == validator_id && !e.amount.is_zero())
            .map(|(k, _)| *k)
            .collect();
        del_keys.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

        let mut distributed_deleg_u128 = 0u128;
        let mut payouts: Vec<((Hash512, Hash512), Amount)> = Vec::with_capacity(del_keys.len());
        for key in &del_keys {
            let d_amt = self.delegations[key].amount.as_atomic();
            let share_u128 = U256::from_mul_u128(deleg_net_u128, d_amt)
                .div_u128(delegated.as_atomic())
                .map(|q| q.low)
                .unwrap_or(0);
            distributed_deleg_u128 = distributed_deleg_u128
                .checked_add(share_u128)
                .ok_or(StakingError::ArithmeticOverflow)?;
            payouts.push((*key, Amount::from_atomic(share_u128)));
        }

        // Residuo de división entera (< número de delegadores Allianz) asignado al validador para conservación exacta.
        // Verificar estrictamente que nunca se distribuya más que `deleg_net_u128` (anti-inflación AUD4-C02).
        let dust_u128 = deleg_net_u128
            .checked_sub(distributed_deleg_u128)
            .ok_or(StakingError::ArithmeticOverflow)?;
        let validator_total_u128 = self_share_u128
            .checked_add(commission_u128)
            .and_then(|v| v.checked_add(dust_u128))
            .ok_or(StakingError::ArithmeticOverflow)?;
        let validator_reward = Amount::from_atomic(validator_total_u128);
        let delegators_reward = Amount::from_atomic(distributed_deleg_u128);

        // Verificar overflow de acumulados antes de mutar
        let cand_new_rewards = self.candidates[validator_id]
            .pending_rewards
            .checked_add(validator_reward)
            .map_err(|_| StakingError::ArithmeticOverflow)?;
        let new_total_dist = self
            .total_rewards_distributed
            .checked_add(total_reward)
            .map_err(|_| StakingError::ArithmeticOverflow)?;
        for (key, amt) in &payouts {
            self.delegations[key]
                .pending_rewards
                .checked_add(*amt)
                .map_err(|_| StakingError::ArithmeticOverflow)?;
        }

        // Aplicar mutaciones atómicamente
        self.candidates.get_mut(validator_id).expect("exists").pending_rewards = cand_new_rewards;
        for (key, amt) in payouts {
            let entry = self.delegations.get_mut(&key).expect("exists");
            entry.pending_rewards = entry.pending_rewards.checked_add(amt).expect("checked");
        }
        self.total_rewards_distributed = new_total_dist;

        Ok((validator_reward, delegators_reward))
    }

    /// Reclama y resetea las recompensas acumuladas de un validador.
    pub fn claim_validator_rewards(
        &mut self,
        validator_id: &Hash512,
    ) -> Result<Amount, StakingError> {
        let cand = self
            .candidates
            .get_mut(validator_id)
            .ok_or(StakingError::CandidateNotFound(*validator_id))?;
        let reward = cand.pending_rewards;
        cand.pending_rewards = Amount::ZERO;
        Ok(reward)
    }

    /// Reclama y resetea las recompensas acumuladas de un delegador con un validador.
    pub fn claim_delegator_rewards(
        &mut self,
        delegator: &Hash512,
        validator_id: &Hash512,
    ) -> Result<Amount, StakingError> {
        let key = (*delegator, *validator_id);
        let entry = self
            .delegations
            .get_mut(&key)
            .ok_or(StakingError::DelegationNotFound {
                delegator: *delegator,
                validator_id: *validator_id,
            })?;
        let reward = entry.pending_rewards;
        entry.pending_rewards = Amount::ZERO;
        if entry.amount.is_zero() {
            self.delegations.remove(&key);
        }
        Ok(reward)
    }

    /// Procesa una prueba irrefutable de doble firma, valida aritmética antes de mutar,
    /// confisca tanto auto-stake como delegaciones (activas y en enfriamiento) y expulsa
    /// inmediatamente al infractor del comité BFT activo.
    pub fn slash_equivocation(
        &mut self,
        proof: &EquivocationProof,
    ) -> Result<Amount, StakingError> {
        // 1. Verificar la prueba sobre una copia para garantizar atomicidad en caso de error
        let mut candidate_probe = self
            .candidates
            .get(&proof.validator_id)
            .ok_or(StakingError::CandidateNotFound(proof.validator_id))?
            .clone();

        let backed_self_stake = candidate_probe.withdrawable_bonded_amount();
        let validator_pending_rewards = candidate_probe.pending_rewards;
        let self_slashed = SlashingProcessor::process_equivocation(&mut candidate_probe, proof)?;

        // 2. Calcular confiscación de delegaciones activas, unbondings y recompensas pendientes (C-STK-01)
        let mut total_slashed_this_event = self_slashed
            .checked_add(validator_pending_rewards)
            .map_err(|_| StakingError::ArithmeticOverflow)?;
        let mut backed_slashed_this_event = backed_self_stake
            .checked_add(validator_pending_rewards)
            .map_err(|_| StakingError::ArithmeticOverflow)?;

        for ((_, vid), entry) in &self.delegations {
            if *vid == proof.validator_id {
                total_slashed_this_event = total_slashed_this_event
                    .checked_add(entry.amount)
                    .and_then(|v| v.checked_add(entry.pending_rewards))
                    .map_err(|_| StakingError::ArithmeticOverflow)?;
                backed_slashed_this_event = backed_slashed_this_event
                    .checked_add(entry.amount)
                    .and_then(|v| v.checked_add(entry.pending_rewards))
                    .map_err(|_| StakingError::ArithmeticOverflow)?;
            }
        }
        for unb in &self.unbonding_delegations {
            if unb.validator_id == proof.validator_id {
                total_slashed_this_event = total_slashed_this_event
                    .checked_add(unb.amount)
                    .map_err(|_| StakingError::ArithmeticOverflow)?;
                backed_slashed_this_event = backed_slashed_this_event
                    .checked_add(unb.amount)
                    .map_err(|_| StakingError::ArithmeticOverflow)?;
            }
        }

        // 3. Verificar overflow en `self.total_slashed` y `self.recyclable_slashed` ANTES de mutar estado
        let new_total_slashed = self
            .total_slashed
            .checked_add(total_slashed_this_event)
            .map_err(|_| StakingError::ArithmeticOverflow)?;
        let new_recyclable_slashed = self
            .recyclable_slashed
            .checked_add(backed_slashed_this_event)
            .map_err(|_| StakingError::ArithmeticOverflow)?;

        // 3b. AUD9-M13: Pre-construir el nuevo comité activo ANTES de comprometer cualquier mutación.
        let updated_committee_opt = if self.active_committee.contains(&proof.validator_id) {
            let remaining: Vec<ValidatorInfo> = self
                .active_committee
                .validators()
                .iter()
                .filter(|v| v.validator_id != proof.validator_id)
                .cloned()
                .collect();
            if remaining.is_empty() {
                return Err(StakingError::InvalidCommittee(
                    "No se puede expulsar al último validador del comité activo mediante slashing"
                        .into(),
                ));
            }
            let updated = ValidatorSet::new(remaining).map_err(|e| {
                StakingError::InvalidCommittee(format!(
                    "Error reconstruyendo comité tras slashing: {e}"
                ))
            })?;
            Some(updated)
        } else {
            None
        };

        // 4. Comprometer la penalización al candidato, delegaciones y comité activo (infallible)
        candidate_probe.genesis_non_withdrawable_stake = Amount::ZERO;
        candidate_probe.delegated_amount = Amount::ZERO;
        candidate_probe.pending_rewards = Amount::ZERO;
        self.candidates.insert(proof.validator_id, candidate_probe);
        self.delegations
            .retain(|(_, vid), _| *vid != proof.validator_id);
        self.unbonding_delegations
            .retain(|u| u.validator_id != proof.validator_id);
        // Purgar cualquier entrada residual del infractor en `unbonding_by_release` (AUD4-M05)
        self.unbonding_by_release.retain(|_, ids| {
            ids.retain(|id| *id != proof.validator_id);
            !ids.is_empty()
        });
        self.total_slashed = new_total_slashed;
        self.recyclable_slashed = new_recyclable_slashed;

        // 5. Expulsión inmediata del comité activo BFT si el infractor pertenecía a él
        if let Some(updated_committee) = updated_committee_opt {
            self.active_committee = updated_committee;
        }

        Ok(total_slashed_this_event)
    }

    /// Ejecuta la transición de época determinista mezclando hashes de bloques y entropía multi-validador (QCs).
    pub fn try_epoch_transition_with_entropy(
        &mut self,
        current_height: rots_types::BlockHeight,
        committed_block_hashes: &[Hash512],
        qc_entropy: &[Hash512],
        target_committee_size: usize,
    ) -> Result<Option<&ValidatorSet>, StakingError> {
        if !self.schedule.is_epoch_boundary(current_height) {
            return Ok(None);
        }

        let target_epoch = self.schedule.epoch_at_height(current_height);
        if target_epoch <= self.current_epoch {
            return Ok(None);
        }

        let seed =
            RandomBeacon::compute_epoch_seed_checked(target_epoch, committed_block_hashes, qc_entropy)?;

        let candidate_list: Vec<ValidatorCandidate> = self.all_candidates();
        let new_committee = StakeWeightedElection::elect_committee(
            &candidate_list,
            &seed,
            target_committee_size,
        )?;

        self.current_epoch = target_epoch;
        self.active_committee = new_committee;

        Ok(Some(&self.active_committee))
    }

    /// Ejecuta la transición de época determinista si se alcanza la frontera de época.
    pub fn try_epoch_transition(
        &mut self,
        current_height: rots_types::BlockHeight,
        committed_block_hashes: &[Hash512],
        target_committee_size: usize,
    ) -> Result<Option<&ValidatorSet>, StakingError> {
        self.try_epoch_transition_with_entropy(
            current_height,
            committed_block_hashes,
            &[],
            target_committee_size,
        )
    }

    /// Retorna el calendario de épocas configurado en el pool de staking.
    #[inline]
    pub fn schedule(&self) -> &EpochSchedule {
        &self.schedule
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

    /// Retorna la suma total de tokens en garantía (propios + delegados) de todos los candidatos activos.
    pub fn total_bonded_stake(&self) -> Amount {
        let mut total = Amount::ZERO;
        for c in self.candidates.values() {
            if c.is_eligible() {
                total = total.saturating_add(c.total_effective_stake());
            }
        }
        total
    }

    /// Retorna una referencia a un candidato por su validator_id si existe.
    pub fn get_candidate(&self, validator_id: &Hash512) -> Option<&ValidatorCandidate> {
        self.candidates.get(validator_id)
    }

    /// Retorna la lista de todos los candidatos registrados en orden determinista por `validator_id`.
    pub fn all_candidates(&self) -> Vec<ValidatorCandidate> {
        let mut list: Vec<ValidatorCandidate> = self.candidates.values().cloned().collect();
        list.sort_unstable_by(|a, b| a.validator_id.as_bytes().cmp(b.validator_id.as_bytes()));
        list
    }

    /// Retorna todas las delegaciones activas en orden determinista.
    pub fn all_delegations(&self) -> Vec<DelegationEntry> {
        let mut list: Vec<DelegationEntry> = self.delegations.values().cloned().collect();
        list.sort_unstable_by(|a, b| {
            a.delegator
                .as_bytes()
                .cmp(b.delegator.as_bytes())
                .then_with(|| a.validator_id.as_bytes().cmp(b.validator_id.as_bytes()))
        });
        list
    }

    /// Retorna las delegaciones activas asociadas a un validador en orden determinista.
    pub fn delegations_for_validator(&self, validator_id: &Hash512) -> Vec<DelegationEntry> {
        let mut list: Vec<DelegationEntry> = self
            .delegations
            .values()
            .filter(|d| &d.validator_id == validator_id)
            .cloned()
            .collect();
        list.sort_unstable_by(|a, b| a.delegator.as_bytes().cmp(b.delegator.as_bytes()));
        list
    }

    /// Retorna las delegaciones en enfriamiento en orden determinista.
    pub fn all_unbonding_delegations(&self) -> Vec<UnbondingDelegation> {
        let mut list = self.unbonding_delegations.clone();
        list.sort_unstable_by(|a, b| {
            a.delegator
                .as_bytes()
                .cmp(b.delegator.as_bytes())
                .then_with(|| a.validator_id.as_bytes().cmp(b.validator_id.as_bytes()))
                .then_with(|| a.release_block.cmp(&b.release_block))
        });
        list
    }

    /// Retorna la cantidad acumulada de tokens confiscados por penalizaciones (slashing).
    #[inline]
    pub fn total_slashed(&self) -> Amount {
        self.total_slashed
    }

    /// Retorna los fondos confiscados respaldados por UTXOs reales pendientes de reciclaje en emisión.
    #[inline]
    pub fn recyclable_slashed(&self) -> Amount {
        self.recyclable_slashed
    }

    /// Retorna el total histórico de recompensas distribuidas entre validadores y delegadores.
    #[inline]
    pub fn total_rewards_distributed(&self) -> Amount {
        self.total_rewards_distributed
    }

    /// Extrae los tokens penalizados respaldados pendientes para transferirlos a la emisión reciclada.
    pub fn take_slashed_for_recycling(&mut self) -> Amount {
        let amount = self.recyclable_slashed;
        self.recyclable_slashed = Amount::ZERO;
        amount
    }

    /// Calcula el compromiso criptográfico determinista (`state_root`) de todo el estado de `StakingPool`
    /// para ser incluido en `BlockHeader.state_root` (cierra C-UTXO-03).
    pub fn state_root(&self) -> Hash512 {
        let mut hasher = Blake3XofHasher::new_with_domain(DOMAIN_STAKING_STATE_ROOT);
        hasher.update(&self.current_epoch.as_u64().to_le_bytes());
        hasher.update(&self.schedule.blocks_per_epoch.to_le_bytes());
        hasher.update(self.active_committee.merkle_root().as_bytes());
        hasher.update(&self.total_slashed.as_atomic().to_le_bytes());
        hasher.update(&self.recyclable_slashed.as_atomic().to_le_bytes());
        hasher.update(&self.total_rewards_distributed.as_atomic().to_le_bytes());

        let candidates = self.all_candidates();
        hasher.update(&(candidates.len() as u64).to_le_bytes());
        for c in candidates {
            hasher.update(c.validator_id.as_bytes());
            hasher.update(&(c.public_key.len() as u32).to_le_bytes());
            hasher.update(&c.public_key);
            hasher.update(&c.bonded_amount.as_atomic().to_le_bytes());
            hasher.update(&c.genesis_non_withdrawable_stake.as_atomic().to_le_bytes());
            hasher.update(&c.delegated_amount.as_atomic().to_le_bytes());
            hasher.update(&c.commission_bps.to_le_bytes());
            hasher.update(&c.pending_rewards.as_atomic().to_le_bytes());
            hasher.update(&c.registered_at_block.to_le_bytes());
            match c.status {
                StakeStatus::Active => {
                    hasher.update(&[0u8]);
                }
                StakeStatus::Unbonding { release_block } => {
                    hasher.update(&[1u8]);
                    hasher.update(&release_block.to_le_bytes());
                }
                StakeStatus::Unbonded => {
                    hasher.update(&[2u8]);
                }
                StakeStatus::Slashed => {
                    hasher.update(&[3u8]);
                }
            }
        }

        let delegations = self.all_delegations();
        hasher.update(&(delegations.len() as u64).to_le_bytes());
        for d in delegations {
            hasher.update(d.delegator.as_bytes());
            hasher.update(d.validator_id.as_bytes());
            hasher.update(&d.amount.as_atomic().to_le_bytes());
            hasher.update(&d.pending_rewards.as_atomic().to_le_bytes());
        }

        let unb = self.all_unbonding_delegations();
        hasher.update(&(unb.len() as u64).to_le_bytes());
        for u in unb {
            hasher.update(u.delegator.as_bytes());
            hasher.update(u.validator_id.as_bytes());
            hasher.update(&u.amount.as_atomic().to_le_bytes());
            hasher.update(&u.release_block.to_le_bytes());
        }

        hasher.finalize_512()
    }

    /// Libera de forma estrictamente determinista (ordenado por `validator_id`) únicamente los depósitos
    /// respaldados por UTXOs reales cuyo periodo de enfriamiento (`unbonding`) ya venció en `current_block`.
    /// Opera en `O(1)` amortizado cuando no hay unbondings maduros gracias al índice `BTreeMap`.
    pub fn process_mature_unbondings(&mut self, current_block: u64) -> Vec<(Hash512, Amount)> {
        let mut released = Vec::new();
        let mature_keys: Vec<u64> = self
            .unbonding_by_release
            .range(..=current_block)
            .map(|(&k, _)| k)
            .collect();

        if mature_keys.is_empty() {
            return released;
        }

        for release_key in mature_keys {
            if let Some(ids) = self.unbonding_by_release.remove(&release_key) {
                for validator_id in ids {
                    if let Some(candidate) = self.candidates.get_mut(&validator_id) {
                        if let StakeStatus::Unbonding { release_block } = candidate.status {
                            if current_block >= release_block {
                                let amt = candidate.withdrawable_bonded_amount();
                                candidate.bonded_amount = Amount::ZERO;
                                candidate.genesis_non_withdrawable_stake = Amount::ZERO;
                                candidate.status = StakeStatus::Unbonded;
                                if !amt.is_zero() {
                                    released.push((candidate.validator_id, amt));
                                }
                            }
                        }
                    }
                }
            }
        }
        released.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        released
    }
}

#[cfg(test)]
mod aud13_tests {
    use super::*;
    use rots_consensus_types::{ViewNumber, Vote};
    use rots_crypto_hash::hash512;
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_types::BlockHeight;

    #[test]
    fn test_aud13_m07_slash_equivocation_last_committee_validator_rejected() {
        let kp = MlDsa87KeyPair::generate().unwrap();
        let pk_bytes = kp.public_key().as_bytes().to_vec();
        let val_id = hash512(&pk_bytes);
        let v1 = ValidatorInfo {
            validator_id: val_id,
            public_key: pk_bytes,
            weight: 1,
        };
        let committee = ValidatorSet::new(vec![v1.clone()]).unwrap();
        let mut pool = StakingPool::new(committee, EpochSchedule::default());

        let extra_backed = Amount::from_tokens(500).unwrap();
        pool.add_stake(&val_id, extra_backed).unwrap();

        let height = BlockHeight::new(5);
        let view = ViewNumber::new(1);
        let block_a = hash512(b"aud13_m07_block_a");
        let block_b = hash512(b"aud13_m07_block_b");

        let digest1 = Vote::compute_digest(&block_a, view, height);
        let sig1 = kp.sign(digest1.as_bytes()).unwrap();
        let vote1 = Vote {
            block_hash: block_a,
            view,
            height,
            voter: val_id,
            signature: sig1.as_bytes().to_vec(),
        };

        let digest2 = Vote::compute_digest(&block_b, view, height);
        let sig2 = kp.sign(digest2.as_bytes()).unwrap();
        let vote2 = Vote {
            block_hash: block_b,
            view,
            height,
            voter: val_id,
            signature: sig2.as_bytes().to_vec(),
        };

        let proof = EquivocationProof::new(vote1, vote2, pool.active_committee()).unwrap();
        let res = pool.slash_equivocation(&proof);
        assert!(
            matches!(res, Err(StakingError::InvalidCommittee(_))),
            "AUD13-M07: slash_equivocation sobre el último validador del comité debe retornar InvalidCommittee, recibido: {:?}",
            res
        );

        // El estado no debe haber sido mutado
        assert!(pool.active_committee().contains(&val_id));
        assert_eq!(pool.total_slashed(), Amount::ZERO);
        let cand = pool
            .all_candidates()
            .into_iter()
            .find(|c| c.validator_id == val_id)
            .unwrap();
        assert_eq!(cand.status, StakeStatus::Active);
        assert_eq!(
            cand.bonded_amount,
            MINIMUM_VALIDATOR_STAKE.checked_add(extra_backed).unwrap()
        );
    }
}
