//! Persistencia atómica en disco para el estado de Staking (`StakingPool`).

use std::path::{Path, PathBuf};
use rots_consensus_types::{ValidatorInfo, ValidatorSet};
use rots_crypto_hash::Hash512;
use rots_staking::{
    DelegationEntry, EpochNumber, EpochSchedule, StakeStatus, StakingPool, UnbondingDelegation,
    ValidatorCandidate, DEFAULT_COMMISSION_BPS,
};
use rots_types::Amount;

use crate::atomic_file::AtomicFile;
use crate::error::StorageError;

pub const STAKING_SNAPSHOT_MAGIC_V1: u32 = 0x53544B31; // "STK1"
pub const STAKING_SNAPSHOT_MAGIC_V2: u32 = 0x53544B32; // "STK2"
pub const STAKING_SNAPSHOT_MAGIC_V3: u32 = 0x53544B33; // "STK3"

pub struct StakingStore {
    base_dir: PathBuf,
}

impl StakingStore {
    pub fn new<P: AsRef<Path>>(base_dir: P) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
        }
    }

    fn snapshot_path(&self) -> PathBuf {
        self.base_dir.join("state").join("staking.snapshot")
    }

    pub fn exists(&self) -> bool {
        self.snapshot_path().exists()
    }

    pub fn save(&self, pool: &StakingPool) -> Result<(), StorageError> {
        let buf = Self::encode_bytes(pool);
        AtomicFile::write_with_checksum(self.snapshot_path(), &buf)
    }

    /// Serializa el estado completo de `StakingPool` a bytes canónicos V3 (usado en disco y State Sync, CRIT-03).
    pub fn encode_bytes(pool: &StakingPool) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&STAKING_SNAPSHOT_MAGIC_V3.to_le_bytes());
        buf.extend_from_slice(&pool.current_epoch().as_u64().to_le_bytes());
        buf.extend_from_slice(&pool.schedule().blocks_per_epoch.to_le_bytes());
        buf.extend_from_slice(&pool.total_slashed().as_atomic().to_le_bytes());
        buf.extend_from_slice(&pool.recyclable_slashed().as_atomic().to_le_bytes());
        buf.extend_from_slice(&pool.total_rewards_distributed().as_atomic().to_le_bytes());

        let committee = pool.active_committee().validators();
        buf.extend_from_slice(&(committee.len() as u32).to_le_bytes());
        for v in committee {
            buf.extend_from_slice(v.validator_id.as_bytes());
            buf.extend_from_slice(&v.weight.to_le_bytes());
            buf.extend_from_slice(&(v.public_key.len() as u32).to_le_bytes());
            buf.extend_from_slice(&v.public_key);
        }

        let candidates = pool.all_candidates();
        buf.extend_from_slice(&(candidates.len() as u32).to_le_bytes());
        for c in candidates {
            buf.extend_from_slice(c.validator_id.as_bytes());
            buf.extend_from_slice(&(c.public_key.len() as u32).to_le_bytes());
            buf.extend_from_slice(&c.public_key);
            buf.extend_from_slice(&c.bonded_amount.as_atomic().to_le_bytes());
            buf.extend_from_slice(&c.genesis_non_withdrawable_stake.as_atomic().to_le_bytes());
            buf.extend_from_slice(&c.delegated_amount.as_atomic().to_le_bytes());
            buf.extend_from_slice(&c.commission_bps.to_le_bytes());
            buf.extend_from_slice(&c.pending_rewards.as_atomic().to_le_bytes());
            buf.extend_from_slice(&c.registered_at_block.to_le_bytes());
            match c.status {
                StakeStatus::Active => buf.push(0u8),
                StakeStatus::Unbonding { release_block } => {
                    buf.push(1u8);
                    buf.extend_from_slice(&release_block.to_le_bytes());
                }
                StakeStatus::Unbonded => buf.push(2u8),
                StakeStatus::Slashed => buf.push(3u8),
            }
        }

        let delegations = pool.all_delegations();
        buf.extend_from_slice(&(delegations.len() as u32).to_le_bytes());
        for d in delegations {
            buf.extend_from_slice(d.delegator.as_bytes());
            buf.extend_from_slice(d.validator_id.as_bytes());
            buf.extend_from_slice(&d.amount.as_atomic().to_le_bytes());
            buf.extend_from_slice(&d.pending_rewards.as_atomic().to_le_bytes());
        }

        let unb_delegations = pool.all_unbonding_delegations();
        buf.extend_from_slice(&(unb_delegations.len() as u32).to_le_bytes());
        for u in unb_delegations {
            buf.extend_from_slice(u.delegator.as_bytes());
            buf.extend_from_slice(u.validator_id.as_bytes());
            buf.extend_from_slice(&u.amount.as_atomic().to_le_bytes());
            buf.extend_from_slice(&u.release_block.to_le_bytes());
        }

        buf
    }

    pub fn load(&self) -> Result<Option<StakingPool>, StorageError> {
        let path = self.snapshot_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = AtomicFile::read_with_checksum(path)?;
        Self::decode_bytes(&raw).map(Some)
    }

    /// Deserializa `StakingPool` desde bytes canónicos V1/V2/V3 validando longitud exacta (CRIT-03).
    pub fn decode_bytes(raw: &[u8]) -> Result<StakingPool, StorageError> {
        if raw.len() < 4 + 8 + 8 + 16 + 4 {
            return Err(StorageError::SerializationError("staking.snapshot truncado".into()));
        }
        let magic = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let (is_v2, is_v3) = match magic {
            STAKING_SNAPSHOT_MAGIC_V1 => (false, false),
            STAKING_SNAPSHOT_MAGIC_V2 => (true, false),
            STAKING_SNAPSHOT_MAGIC_V3 => (true, true),
            _ => {
                return Err(StorageError::SerializationError(
                    "Magic inválido en staking.snapshot".into(),
                ));
            }
        };

        let mut offset = 4usize;
        let current_epoch =
            EpochNumber::new(u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap()));
        offset += 8;
        let blocks_per_epoch = u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap());
        offset += 8;
        let total_slashed =
            Amount::from_atomic(u128::from_le_bytes(raw[offset..offset + 16].try_into().unwrap()));
        offset += 16;

        let recyclable_slashed = if is_v3 {
            let end = offset
                .checked_add(16)
                .ok_or_else(|| StorageError::SerializationError("Desbordamiento recyclable".into()))?;
            if raw.len() < end {
                return Err(StorageError::SerializationError(
                    "recyclable_slashed truncado en staking.snapshot".into(),
                ));
            }
            let val =
                Amount::from_atomic(u128::from_le_bytes(raw[offset..end].try_into().unwrap()));
            offset = end;
            val
        } else {
            Amount::ZERO
        };

        let total_rewards_distributed = if is_v2 {
            let end = offset
                .checked_add(16)
                .ok_or_else(|| StorageError::SerializationError("Desbordamiento rewards".into()))?;
            if raw.len() < end {
                return Err(StorageError::SerializationError(
                    "total_rewards_distributed truncado en staking.snapshot".into(),
                ));
            }
            let val =
                Amount::from_atomic(u128::from_le_bytes(raw[offset..end].try_into().unwrap()));
            offset = end;
            val
        } else {
            Amount::ZERO
        };

        const MAX_COMMITTEE: usize = 10_000;
        const MAX_CANDIDATES: usize = 100_000;
        const MAX_DELEGATIONS: usize = 500_000;
        const MAX_PK_LEN: usize = 8_192;

        if raw.len() < offset.checked_add(4).unwrap_or(usize::MAX) {
            return Err(StorageError::SerializationError("comm_len truncado".into()));
        }
        let comm_len = u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if comm_len > MAX_COMMITTEE {
            return Err(StorageError::SerializationError(
                "Comité excede límite en staking.snapshot".into(),
            ));
        }
        let mut committee_vals = Vec::with_capacity(comm_len.min(1024));
        for _ in 0..comm_len {
            let head_end = offset
                .checked_add(64 + 8 + 4)
                .ok_or_else(|| StorageError::SerializationError("Desbordamiento en comité".into()))?;
            if raw.len() < head_end {
                return Err(StorageError::SerializationError(
                    "Comité truncado en staking.snapshot".into(),
                ));
            }
            let validator_id = Hash512::try_from_slice(&raw[offset..offset + 64])
                .map_err(|e| StorageError::SerializationError(e.to_string()))?;
            offset += 64;
            let weight = u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap());
            offset += 8;
            let pk_len = u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            let pk_end = offset.checked_add(pk_len).ok_or_else(|| {
                StorageError::SerializationError("Desbordamiento en PK comité".into())
            })?;
            if pk_len > MAX_PK_LEN || raw.len() < pk_end {
                return Err(StorageError::SerializationError(
                    "PK inválida o truncada en staking.snapshot".into(),
                ));
            }
            let public_key = raw[offset..pk_end].to_vec();
            offset = pk_end;
            committee_vals.push(ValidatorInfo {
                validator_id,
                public_key,
                weight,
            });
        }
        let active_committee = ValidatorSet::new(committee_vals)
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;

        let cand_hdr_end = offset.checked_add(4).ok_or_else(|| {
            StorageError::SerializationError("Desbordamiento en conteo candidatos".into())
        })?;
        if raw.len() < cand_hdr_end {
            return Err(StorageError::SerializationError(
                "Conteo de candidatos faltante".into(),
            ));
        }
        let cand_len = u32::from_le_bytes(raw[offset..cand_hdr_end].try_into().unwrap()) as usize;
        offset = cand_hdr_end;
        if cand_len > MAX_CANDIDATES {
            return Err(StorageError::SerializationError(
                "Candidatos exceden límite en staking.snapshot".into(),
            ));
        }
        let extra_v2_cand_bytes = (if is_v2 { 16 + 2 + 16 } else { 0 }) + (if is_v3 { 16 } else { 0 });
        let mut candidates = Vec::with_capacity(cand_len.min(1024));
        let mut seen_validators = std::collections::HashSet::with_capacity(cand_len.min(1024));
        for _ in 0..cand_len {
            let head_end = offset
                .checked_add(64 + 4)
                .ok_or_else(|| StorageError::SerializationError("Desbordamiento en candidato".into()))?;
            if raw.len() < head_end {
                return Err(StorageError::SerializationError("Candidato truncado".into()));
            }
            let validator_id = Hash512::try_from_slice(&raw[offset..offset + 64])
                .map_err(|e| StorageError::SerializationError(e.to_string()))?;
            offset += 64;
            if !seen_validators.insert(validator_id) {
                return Err(StorageError::SerializationError(
                    "Candidato duplicado en StakingStore".into(),
                ));
            }
            let pk_len = u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            let body_end = offset
                .checked_add(pk_len)
                .and_then(|v| v.checked_add(16 + extra_v2_cand_bytes + 8 + 1))
                .ok_or_else(|| {
                    StorageError::SerializationError("Desbordamiento en datos candidato".into())
                })?;
            if pk_len == 0 || pk_len > MAX_PK_LEN || raw.len() < body_end {
                return Err(StorageError::SerializationError(
                    "Datos de candidato inválidos o truncados".into(),
                ));
            }
            let public_key = raw[offset..offset + pk_len].to_vec();
            offset += pk_len;
            // AUD7-B05: Verificar vínculo criptográfico `hash512(public_key) == validator_id`.
            if rots_crypto_hash::hash512(&public_key) != validator_id {
                return Err(StorageError::SerializationError(
                    "validator_id inconsistente con hash512(public_key) en StakingStore".into(),
                ));
            }
            let bonded_amount = Amount::from_atomic(u128::from_le_bytes(
                raw[offset..offset + 16].try_into().unwrap(),
            ));
            offset += 16;

            let genesis_non_withdrawable_stake = if is_v3 {
                let g = Amount::from_atomic(u128::from_le_bytes(
                    raw[offset..offset + 16].try_into().unwrap(),
                ));
                offset += 16;
                if g > bonded_amount {
                    return Err(StorageError::SerializationError(
                        "genesis_non_withdrawable_stake excede bonded_amount en StakingStore".into(),
                    ));
                }
                g
            } else {
                Amount::ZERO
            };

            let (delegated_amount, commission_bps, pending_rewards) = if is_v2 {
                let d_amt = Amount::from_atomic(u128::from_le_bytes(
                    raw[offset..offset + 16].try_into().unwrap(),
                ));
                offset += 16;
                let comm = u16::from_le_bytes(raw[offset..offset + 2].try_into().unwrap());
                offset += 2;
                if comm > 10_000 {
                    return Err(StorageError::SerializationError(
                        "commission_bps excede 10000 en StakingStore".into(),
                    ));
                }
                let rew = Amount::from_atomic(u128::from_le_bytes(
                    raw[offset..offset + 16].try_into().unwrap(),
                ));
                offset += 16;
                (d_amt, comm, rew)
            } else {
                (Amount::ZERO, DEFAULT_COMMISSION_BPS, Amount::ZERO)
            };

            let registered_at_block =
                u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap());
            offset += 8;
            let status_tag = raw[offset];
            offset += 1;
            let status = match status_tag {
                0 => StakeStatus::Active,
                1 => {
                    let rel_end = offset.checked_add(8).ok_or_else(|| {
                        StorageError::SerializationError("Desbordamiento release_block".into())
                    })?;
                    if raw.len() < rel_end {
                        return Err(StorageError::SerializationError(
                            "release_block truncado".into(),
                        ));
                    }
                    let release_block =
                        u64::from_le_bytes(raw[offset..rel_end].try_into().unwrap());
                    offset = rel_end;
                    StakeStatus::Unbonding { release_block }
                }
                2 => StakeStatus::Unbonded,
                3 => StakeStatus::Slashed,
                other => {
                    return Err(StorageError::SerializationError(format!(
                        "Estado de stake desconocido: {}",
                        other
                    )))
                }
            };
            candidates.push(ValidatorCandidate {
                validator_id,
                public_key,
                bonded_amount,
                genesis_non_withdrawable_stake,
                delegated_amount,
                commission_bps,
                pending_rewards,
                status,
                registered_at_block,
            });
        }

        let mut delegations = Vec::new();
        let mut unbonding_delegations = Vec::new();
        if is_v2 {
            let del_hdr_end = offset.checked_add(4).ok_or_else(|| {
                StorageError::SerializationError("Desbordamiento delegaciones".into())
            })?;
            if raw.len() < del_hdr_end {
                return Err(StorageError::SerializationError(
                    "Conteo de delegaciones truncado".into(),
                ));
            }
            let del_len = u32::from_le_bytes(raw[offset..del_hdr_end].try_into().unwrap()) as usize;
            offset = del_hdr_end;
            if del_len > MAX_DELEGATIONS {
                return Err(StorageError::SerializationError(
                    "Delegaciones exceden límite en staking.snapshot".into(),
                ));
            }
            delegations.reserve(del_len.min(1024));
            let mut seen_delegations: std::collections::HashSet<(Hash512, Hash512)> =
                std::collections::HashSet::with_capacity(del_len.min(1024));
            let mut delegated_sum_by_val: std::collections::HashMap<Hash512, u128> =
                std::collections::HashMap::new();
            for _ in 0..del_len {
                let end = offset.checked_add(64 + 64 + 16 + 16).ok_or_else(|| {
                    StorageError::SerializationError("Desbordamiento entrada delegación".into())
                })?;
                if raw.len() < end {
                    return Err(StorageError::SerializationError(
                        "Entrada de delegación truncada".into(),
                    ));
                }
                let delegator = Hash512::try_from_slice(&raw[offset..offset + 64])
                    .map_err(|e| StorageError::SerializationError(e.to_string()))?;
                offset += 64;
                let validator_id = Hash512::try_from_slice(&raw[offset..offset + 64])
                    .map_err(|e| StorageError::SerializationError(e.to_string()))?;
                offset += 64;
                let amount = Amount::from_atomic(u128::from_le_bytes(
                    raw[offset..offset + 16].try_into().unwrap(),
                ));
                offset += 16;
                let pending_rewards = Amount::from_atomic(u128::from_le_bytes(
                    raw[offset..offset + 16].try_into().unwrap(),
                ));
                offset += 16;
                if !seen_validators.contains(&validator_id) {
                    return Err(StorageError::SerializationError(
                        "Delegación referencia validator_id inexistente en staking.snapshot".into(),
                    ));
                }
                if !seen_delegations.insert((delegator, validator_id)) {
                    return Err(StorageError::SerializationError(
                        "Delegación duplicada (delegator, validator_id) en staking.snapshot".into(),
                    ));
                }
                let sum = delegated_sum_by_val.entry(validator_id).or_insert(0);
                *sum = sum.checked_add(amount.as_allianz()).ok_or_else(|| {
                    StorageError::SerializationError(
                        "Overflow sumando delegaciones en staking.snapshot".into(),
                    )
                })?;
                delegations.push(DelegationEntry {
                    delegator,
                    validator_id,
                    amount,
                    pending_rewards,
                });
            }
            for cand in &candidates {
                let actual = delegated_sum_by_val
                    .get(&cand.validator_id)
                    .copied()
                    .unwrap_or(0);
                if actual != cand.delegated_amount.as_allianz() {
                    return Err(StorageError::SerializationError(
                        "Discrepancia entre suma de delegaciones y delegated_amount del validador en staking.snapshot"
                            .into(),
                    ));
                }
            }

            let unb_hdr_end = offset.checked_add(4).ok_or_else(|| {
                StorageError::SerializationError("Desbordamiento unbonding delegaciones".into())
            })?;
            if raw.len() < unb_hdr_end {
                return Err(StorageError::SerializationError(
                    "Conteo de unbonding delegaciones truncado".into(),
                ));
            }
            let unb_len = u32::from_le_bytes(raw[offset..unb_hdr_end].try_into().unwrap()) as usize;
            offset = unb_hdr_end;
            if unb_len > MAX_DELEGATIONS {
                return Err(StorageError::SerializationError(
                    "Unbonding delegaciones exceden límite".into(),
                ));
            }
            unbonding_delegations.reserve(unb_len.min(1024));
            for _ in 0..unb_len {
                let end = offset.checked_add(64 + 64 + 16 + 8).ok_or_else(|| {
                    StorageError::SerializationError("Desbordamiento unbonding delegación".into())
                })?;
                if raw.len() < end {
                    return Err(StorageError::SerializationError(
                        "Unbonding delegación truncada".into(),
                    ));
                }
                let delegator = Hash512::try_from_slice(&raw[offset..offset + 64])
                    .map_err(|e| StorageError::SerializationError(e.to_string()))?;
                offset += 64;
                let validator_id = Hash512::try_from_slice(&raw[offset..offset + 64])
                    .map_err(|e| StorageError::SerializationError(e.to_string()))?;
                offset += 64;
                let amount = Amount::from_atomic(u128::from_le_bytes(
                    raw[offset..offset + 16].try_into().unwrap(),
                ));
                offset += 16;
                let release_block =
                    u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap());
                offset += 8;
                unbonding_delegations.push(UnbondingDelegation {
                    delegator,
                    validator_id,
                    amount,
                    release_block,
                });
            }
        }

        if offset != raw.len() {
            return Err(StorageError::SerializationError(
                "Bytes residuales en staking.snapshot".into(),
            ));
        }

        Ok(StakingPool::from_full_state_v3(
            candidates,
            delegations,
            unbonding_delegations,
            EpochSchedule::new(blocks_per_epoch),
            current_epoch,
            active_committee,
            total_slashed,
            recyclable_slashed,
            total_rewards_distributed,
        ))
    }
}
