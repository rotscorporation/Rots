//! Elección determinista de comités de validadores ponderada por stake con resistencia anti-Sybil.

use rots_consensus_types::{ValidatorInfo, ValidatorSet};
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
}
