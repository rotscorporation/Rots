//! Elección determinista de comités de validadores ponderada por stake con resistencia anti-Sybil.

use std::collections::BTreeMap;

use rots_consensus_types::{ShardId, ValidatorInfo, ValidatorSet, ViewNumber};
use rots_crypto_hash::{Blake3XofHasher, Hash512};
use rots_types::{Amount, U256};

use super::bond::ValidatorCandidate;
use super::error::StakingError;

/// Algoritmo de elección de comité para la red pública Rots.
pub struct StakeWeightedElection;

impl StakeWeightedElection {
    pub const ELECTION_DOMAIN: &'static [u8] = b"ROTS_COMMITTEE_ELECTION_V1";

    /// Constante fija determinista en punto fijo Q60 para ln(2) = 0.6931471805599453...
    pub const LN2_Q60: u128 = 799_110_488_663_806_935;

    /// Calcula el puntaje determinista ponderado por stake para un candidato utilizando
    /// el algoritmo A-Res (Weighted Random Sampling Without Replacement de Efraimidis-Spirakis).
    ///
    /// Dado un valor pseudoaleatorio uniforme $U \in (0, 1)$ derivado de la semilla de la época y el ID del validador:
    /// \[
    /// X \sim \text{Exp}(1) = -\ln(U)
    /// \]
    /// El puntaje de ordenamiento es:
    /// \[
    /// \text{Score} = \frac{W \cdot 2^{64}}{X}
    /// \]
    /// donde $W$ es el stake en garantía (`bonded_amount`).
    ///
    /// Propiedades matemáticas de seguridad:
    /// 1. La probabilidad de que un candidato sea seleccionado en cada ronda de sorteo es estrictamente
    ///    proporcional a su stake: $P(\text{Score}_i > \text{Score}_j) = \frac{W_i}{W_i + W_j}$.
    /// 2. Inmunidad Sybil: Un atacante que divida su stake $W$ en $N$ identidades de stake $W/N$
    ///    obtiene exactamente la misma probabilidad acumulada de selección que una sola identidad consolidada con $W$.
    /// 3. Determinismo aritmético al 100%: Se calcula íntegramente mediante aritmética entera en punto fijo Q60
    ///    y enteros de 256 bits (`U256`), garantizando identidad bit a bit sin importar la CPU o sistema operativo.
    pub fn compute_stake_weighted_score(
        seed: &Hash512,
        validator_id: &Hash512,
        bonded_amount: Amount,
    ) -> U256 {
        let mut hasher = Blake3XofHasher::new_with_domain(Self::ELECTION_DOMAIN);
        hasher.update(seed.as_bytes());
        hasher.update(validator_id.as_bytes());
        let hash = hasher.finalize_512();

        // Extraer los primeros 8 bytes como número pseudoaleatorio uniforme r en [1, 2^64 - 1]
        let mut r_bytes = [0u8; 8];
        r_bytes.copy_from_slice(&hash.as_bytes()[0..8]);
        let r = u64::from_le_bytes(r_bytes).max(1);

        // Descomposición r = 2^k * (1 + (r - 2^k) / 2^k)
        let lz = r.leading_zeros();
        let k = 63 - lz;
        let two_k = 1u128 << k;
        let m = (r as u128).saturating_sub(two_k);

        // z = (r - 2^k) / (r + 2^k) en escala de punto fijo Q60
        let z_num = m << 60;
        let z_den = (r as u128) + two_k;
        let z = z_num / z_den;

        // Serie de Taylor para ln((1+z)/(1-z)) = 2 * (z + z^3/3 + z^5/5 + z^7/7 + z^9/9 + z^11/11 + z^13/13 + z^15/15)
        let z2 = (z * z) >> 60;
        let z3 = (z * z2) >> 60;
        let z5 = (z3 * z2) >> 60;
        let z7 = (z5 * z2) >> 60;
        let z9 = (z7 * z2) >> 60;
        let z11 = (z9 * z2) >> 60;
        let z13 = (z11 * z2) >> 60;
        let z15 = (z13 * z2) >> 60;

        let series = z + z3 / 3 + z5 / 5 + z7 / 7 + z9 / 9 + z11 / 11 + z13 / 13 + z15 / 15;
        let ln_1_plus_y = 2 * series;

        let ln_r = (k as u128) * Self::LN2_Q60 + ln_1_plus_y;
        let ln_2_64 = 64u128 * Self::LN2_Q60;

        // Variable exponencial X_exp = -ln(u) en escala Q60 (siempre >= 1)
        let x_exp = ln_2_64.saturating_sub(ln_r).max(1);

        // Score = (bonded_amount * 2^64) / x_exp
        let weight = bonded_amount.as_atomic() as u128;
        let num = U256::from_mul_u128(weight, 1u128 << 64);
        num.div_u128(x_exp).unwrap_or(U256::ZERO)
    }

    /// Elige el conjunto de validadores (`ValidatorSet`) para la nueva época.
    /// Utiliza la semilla del RandomBeacon y los candidatos elegibles activos,
    /// garantizando que la probabilidad de selección esté estrictamente ponderada por el stake depositado.
    pub fn elect_committee(
        candidates: &[ValidatorCandidate],
        seed: &Hash512,
        target_committee_size: usize,
    ) -> Result<ValidatorSet, StakingError> {
        let eligible: Vec<&ValidatorCandidate> = candidates
            .iter()
            .filter(|c| c.is_eligible())
            .collect();

        if eligible.len() < 4 {
            return Err(StakingError::InsufficientActiveValidators {
                active: eligible.len(),
                minimum_required: 4,
            });
        }

        // 1. Calculamos el puntaje determinista pseudoaleatorio ponderado por stake efectivo (propio + delegado)
        let mut scored_candidates: Vec<(U256, Hash512, &ValidatorCandidate)> = eligible
            .into_iter()
            .map(|c| {
                let score = Self::compute_stake_weighted_score(
                    seed,
                    &c.validator_id,
                    c.total_effective_stake(),
                );
                let raw_hash = {
                    let mut hasher = Blake3XofHasher::new_with_domain(Self::ELECTION_DOMAIN);
                    hasher.update(seed.as_bytes());
                    hasher.update(c.validator_id.as_bytes());
                    hasher.finalize_512()
                };
                (score, raw_hash, c)
            })
            .collect();

        // 2. Ordenamos por puntaje determinista descendente (mayor puntaje = mejor ubicación por stake)
        // Desempate determinista por raw_hash y luego validator_id
        scored_candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.validator_id.cmp(&a.2.validator_id))
        });

        let committee_size = target_committee_size
            .max(4)
            .min(scored_candidates.len());

        let mut validator_infos = Vec::with_capacity(committee_size);

        for (_, _, candidate) in scored_candidates.into_iter().take(committee_size) {
            // Peso de voto de alta resolución: 1 punto de voto por cada 1 ROTS de stake efectivo (sin truncamiento de 50%).
            // Como el suministro máximo es 100M ROTS (10^8 << u64::MAX), no hay riesgo de desbordamiento.
            let effective_allianz = candidate.total_effective_stake().as_allianz();
            let weight_u128 = (effective_allianz / Amount::ATOMIC_UNITS_PER_TOKEN).max(1);
            let weight = u64::try_from(weight_u128).unwrap_or(u64::MAX);

            validator_infos.push(ValidatorInfo {
                validator_id: candidate.validator_id,
                public_key: candidate.public_key.clone(),
                weight,
            });
        }

        ValidatorSet::new(validator_infos)
            .map_err(|e| StakingError::InvalidCommittee(e.to_string()))
    }

    /// Sortition criptográfico PQC por vista (inspirado en Algorand PPoS):
    /// Cuando el comité de época supera `subcommittee_size` (ej. `K = 21..32`), sortea
    /// determinísticamente un subcomité ponderado por stake para la vista actual usando
    /// `BLAKE3-512("ROTS-VIEW-SORTITION-V1", beacon_seed || view)` y A-Res en punto fijo Q60.
    pub fn select_view_subcommittee(
        committee: &ValidatorSet,
        beacon_seed: &Hash512,
        view: ViewNumber,
        subcommittee_size: usize,
    ) -> Result<ValidatorSet, StakingError> {
        let k = subcommittee_size.max(4);
        if committee.len() <= k {
            return Ok(committee.clone());
        }

        let mut view_hasher = Blake3XofHasher::new_with_domain(b"ROTS-VIEW-SORTITION-V1");
        view_hasher.update(beacon_seed.as_bytes());
        view_hasher.update(&view.as_u64().to_le_bytes());
        let view_seed = view_hasher.finalize_512();

        let mut scored: Vec<(U256, Hash512, ValidatorInfo)> = committee
            .validators()
            .iter()
            .map(|v| {
                let stake_amt = Amount::from_allianz((v.weight.max(1) as u128) * Amount::ATOMIC_UNITS_PER_TOKEN);
                let score = Self::compute_stake_weighted_score(&view_seed, &v.validator_id, stake_amt);
                let mut tie_h = Blake3XofHasher::new_with_domain(b"ROTS-VIEW-SORTITION-TIE-V1");
                tie_h.update(view_seed.as_bytes());
                tie_h.update(v.validator_id.as_bytes());
                (score, tie_h.finalize_512(), v.clone())
            })
            .collect();

        scored.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.validator_id.cmp(&a.2.validator_id))
        });

        let selected: Vec<ValidatorInfo> = scored.into_iter().take(k).map(|(_, _, v)| v).collect();
        ValidatorSet::new(selected).map_err(|e| StakingError::InvalidCommittee(e.to_string()))
    }

    /// Asigna determinísticamente subcomités aleatorios por época para `active_shards` shards
    /// utilizando el sorteo ponderado por stake **A-Res Q60** y balanceo de peso entre shards
    /// (prevención anti-Single-Shard Takeover).
    ///
    /// Reglas de seguridad:
    /// - Guardrail duro: exige `eligible.len() >= (active_shards as usize) * min_per_shard`
    ///   (con `min_per_shard >= 4` para seguridad BFT 3f+1).
    /// - En `Monolithic` (`active_shards == 1`), retorna un único `ValidatorSet` para `ShardId(0)`.
    /// - En `Sharded` (`active_shards >= 2`), ordena todos los candidatos elegibles con A-Res Q60
    ///   derivado de `epoch_seed` y distribuye cada validador al shard con menor peso acumulado
    ///   (desempatando por menor cantidad de miembros y luego `shard_id`), garantizando comités
    ///   disjuntos, impredecibles y balanceados en stake.
    pub fn assign_shard_committees(
        candidates: &[ValidatorCandidate],
        epoch_seed: &Hash512,
        active_shards: u16,
        min_per_shard: usize,
    ) -> Result<BTreeMap<ShardId, ValidatorSet>, StakingError> {
        let s = active_shards.max(1) as usize;
        let min_shard_sz = min_per_shard.max(4);
        let required_total = s.saturating_mul(min_shard_sz);

        let eligible: Vec<&ValidatorCandidate> = candidates
            .iter()
            .filter(|c| c.is_eligible())
            .collect();

        if eligible.len() < required_total {
            return Err(StakingError::InsufficientActiveValidators {
                active: eligible.len(),
                minimum_required: required_total,
            });
        }

        // Derivar semilla específica para asignación multi-shard
        let mut domain_h = Blake3XofHasher::new_with_domain(b"ROTS-SHARD-COMMITTEES-V1");
        domain_h.update(epoch_seed.as_bytes());
        domain_h.update(&active_shards.to_le_bytes());
        let shard_seed = domain_h.finalize_512();

        // 1. Ordenar candidatos con sorteo A-Res Q60 determinista
        let mut scored: Vec<(U256, Hash512, ValidatorInfo)> = eligible
            .into_iter()
            .map(|c| {
                let eff = c.total_effective_stake();
                let score = Self::compute_stake_weighted_score(&shard_seed, &c.validator_id, eff);
                let mut tie_h = Blake3XofHasher::new_with_domain(b"ROTS-SHARD-COMMITTEES-TIE-V1");
                tie_h.update(shard_seed.as_bytes());
                tie_h.update(c.validator_id.as_bytes());

                let weight_u128 = (eff.as_allianz() / Amount::ATOMIC_UNITS_PER_TOKEN).max(1);
                let weight = u64::try_from(weight_u128).unwrap_or(u64::MAX);
                let info = ValidatorInfo {
                    validator_id: c.validator_id,
                    public_key: c.public_key.clone(),
                    weight,
                };
                (score, tie_h.finalize_512(), info)
            })
            .collect();

        scored.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.validator_id.cmp(&a.2.validator_id))
        });

        if s == 1 {
            let all_vals: Vec<ValidatorInfo> = scored.into_iter().map(|(_, _, v)| v).collect();
            let set = ValidatorSet::new(all_vals)
                .map_err(|e| StakingError::InvalidCommittee(e.to_string()))?;
            let mut map = BTreeMap::new();
            map.insert(ShardId::BEACON, set);
            return Ok(map);
        }

        // 2. Asignación balanceada en peso y tamaño entre los S shards:
        //    primero garantizamos al menos `min_shard_sz` validadores por shard con balanceo de peso,
        //    y luego asignamos los restantes al shard con menor peso acumulado.
        let mut buckets: Vec<Vec<ValidatorInfo>> = vec![Vec::new(); s];
        let mut weights: Vec<u128> = vec![0u128; s];

        for (_, _, info) in scored {
            // Priorizar shards que aún no alcanzan `min_shard_sz`
            let need_min = buckets.iter().any(|b| b.len() < min_shard_sz);
            let target_idx = (0..s)
                .filter(|&i| !need_min || buckets[i].len() < min_shard_sz)
                .min_by(|&a, &b| {
                    weights[a]
                        .cmp(&weights[b])
                        .then_with(|| buckets[a].len().cmp(&buckets[b].len()))
                        .then_with(|| a.cmp(&b))
                })
                .unwrap_or(0);

            weights[target_idx] = weights[target_idx].saturating_add(info.weight as u128);
            buckets[target_idx].push(info);
        }

        let mut committees = BTreeMap::new();
        for (idx, members) in buckets.into_iter().enumerate() {
            let set = ValidatorSet::new(members)
                .map_err(|e| StakingError::InvalidCommittee(e.to_string()))?;
            committees.insert(ShardId::new(idx as u16), set);
        }

        Ok(committees)
    }
}

#[cfg(test)]
mod shard_election_tests {
    use super::*;
    use rots_crypto_hash::hash512;

    fn make_candidate(i: u8, tokens: u128) -> ValidatorCandidate {
        let pk = vec![i; 64];
        let id = hash512(&pk);
        ValidatorCandidate::new(
            id,
            pk,
            Amount::from_allianz(tokens * Amount::ATOMIC_UNITS_PER_TOKEN),
            0,
        )
    }

    #[test]
    fn test_assign_shard_committees_balanced_disjoint_and_guardrail() {
        let candidates: Vec<_> = (0..12u8)
            .map(|i| make_candidate(i, 100 + (i as u128) * 25))
            .collect();
        let seed = Hash512::from_bytes([0x42; 64]);

        // Guardrail: 2 shards con min_per_shard = 8 requiere 16 validadores -> debe fallar con 12
        assert!(StakeWeightedElection::assign_shard_committees(&candidates, &seed, 2, 8).is_err());

        // 2 shards con min_per_shard = 4 -> éxito, disjuntos y deterministas
        let c1 = StakeWeightedElection::assign_shard_committees(&candidates, &seed, 2, 4)
            .expect("asignación 2 shards");
        let c2 = StakeWeightedElection::assign_shard_committees(&candidates, &seed, 2, 4)
            .expect("determinismo");
        assert_eq!(c1.len(), 2);
        assert_eq!(c1[&ShardId(0)].merkle_root(), c2[&ShardId(0)].merkle_root());
        assert_eq!(c1[&ShardId(1)].merkle_root(), c2[&ShardId(1)].merkle_root());

        // Verificar que son estrictamente disjuntos y cubren los 12 validadores
        let mut seen = std::collections::HashSet::new();
        for set in c1.values() {
            assert!(set.len() >= 4);
            for v in set.validators() {
                assert!(seen.insert(v.validator_id));
            }
        }
        assert_eq!(seen.len(), 12);

        // Balanceo de peso: diferencia relativa moderada entre shards
        let w0 = c1[&ShardId(0)].total_weight();
        let w1 = c1[&ShardId(1)].total_weight();
        let diff = w0.abs_diff(w1);
        assert!(diff < (w0 + w1) / 3);
    }
}
