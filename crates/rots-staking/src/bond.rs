//! Modelado de depósitos en garantía (Stake bonds) y candidatos a validador.

use rots_crypto_hash::Hash512;
use rots_types::Amount;

/// Depósito mínimo obligatorio para registrarse como candidato a validador (10.000 Rots).
pub const MINIMUM_VALIDATOR_STAKE: Amount = Amount::from_atomic(10_000 * Amount::ATOMIC_UNITS_PER_TOKEN);

/// Monto mínimo para delegar stake a un validador (1 Rots).
pub const MINIMUM_DELEGATION_STAKE: Amount = Amount::from_atomic(Amount::ATOMIC_UNITS_PER_TOKEN);

/// Tasa de comisión por defecto de un validador sobre recompensas de delegadores (500 bps = 5%).
pub const DEFAULT_COMMISSION_BPS: u16 = 500;

/// Tasa de comisión máxima permitida (10.000 bps = 100%).
pub const MAX_COMMISSION_BPS: u16 = 10_000;

/// Dirección canónica de la reserva de Staking de la red ROTS (Hash512 con separación de dominio).
pub fn staking_reserve_address() -> Hash512 {
    rots_crypto_hash::hash512_with_domain(b"ROTS-STAKING-RESERVE-V1", b"staking_reserve_vault")
}

/// Dirección canónica de señalización on-chain para iniciar retiro (unbonding) de stake.
pub fn staking_unbond_address() -> Hash512 {
    rots_crypto_hash::hash512_with_domain(b"ROTS-STAKING-UNBOND-V1", b"staking_unbond_signal")
}

/// Duración del periodo de enfriamiento (unbonding) en bloques antes de liberar el depósito (~2 horas a 2s/bloque).
pub const UNBONDING_PERIOD_BLOCKS: u64 = 3_600;

/// Estado operativo de un candidato o validador en el pool de staking.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StakeStatus {
    /// Activo y elegible para participar en comités BFT.
    Active,
    /// En proceso de retiro; no elegible para nuevos comités, fondos bloqueados hasta `release_block`.
    Unbonding { release_block: u64 },
    /// Fondos retirados con éxito; el candidato finalizó su periodo de retiro.
    Unbonded,
    /// Penalizado irrevocablemente por violación de reglas de seguridad (doble voto).
    Slashed,
}

/// Registro de una delegación activa de un delegador hacia un validador.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationEntry {
    /// Dirección del delegador (Hash512).
    pub delegator: Hash512,
    /// Identificador del validador destino.
    pub validator_id: Hash512,
    /// Monto actualmente delegado.
    pub amount: Amount,
    /// Recompensas acumuladas pendientes de reclamo.
    pub pending_rewards: Amount,
}

/// Registro de una delegación en periodo de enfriamiento (unbonding) sujeta aún a slashing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnbondingDelegation {
    /// Dirección del delegador.
    pub delegator: Hash512,
    /// Identificador del validador del cual se retira.
    pub validator_id: Hash512,
    /// Monto en enfriamiento.
    pub amount: Amount,
    /// Bloque en el que madura y puede liberarse.
    pub release_block: u64,
}

/// Registro de un candidato a validador en la red abierta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorCandidate {
    /// Identificador del validador (Hash512 de su clave pública post-cuántica).
    pub validator_id: Hash512,
    /// Clave pública post-cuántica en formato serializado.
    pub public_key: Vec<u8>,
    /// Cantidad de tokens Rots depositados en garantía propia (auto-stake total efectivo).
    pub bonded_amount: Amount,
    /// Porción fundacional de génesis sin UTXO de respaldo (no retirable ni reciclable para impedir inflación > 100M).
    pub genesis_non_withdrawable_stake: Amount,
    /// Suma total de tokens Rots delegados por terceros hacia este validador.
    pub delegated_amount: Amount,
    /// Comisión del validador sobre recompensas de delegadores en puntos básicos (0..=10_000).
    pub commission_bps: u16,
    /// Recompensas acumuladas pendientes de reclamo para el validador.
    pub pending_rewards: Amount,
    /// Estado actual del stake.
    pub status: StakeStatus,
    /// Altura de bloque en que fue registrado.
    pub registered_at_block: u64,
}

impl ValidatorCandidate {
    /// Crea un nuevo candidato a validador con estado activo respaldado por depósito UTXO real.
    pub fn new(
        validator_id: Hash512,
        public_key: Vec<u8>,
        bonded_amount: Amount,
        registered_at_block: u64,
    ) -> Self {
        Self {
            validator_id,
            public_key,
            bonded_amount,
            genesis_non_withdrawable_stake: Amount::ZERO,
            delegated_amount: Amount::ZERO,
            commission_bps: DEFAULT_COMMISSION_BPS,
            pending_rewards: Amount::ZERO,
            status: StakeStatus::Active,
            registered_at_block,
        }
    }

    /// Crea un validador fundacional de génesis cuyo peso inicial NO tiene UTXO de respaldo
    /// y por tanto NO puede retirarse ni reciclarse en emisión (cierra C-STK-02).
    pub fn new_genesis_foundational(
        validator_id: Hash512,
        public_key: Vec<u8>,
        foundational_weight_stake: Amount,
    ) -> Self {
        Self {
            validator_id,
            public_key,
            bonded_amount: foundational_weight_stake,
            genesis_non_withdrawable_stake: foundational_weight_stake,
            delegated_amount: Amount::ZERO,
            commission_bps: DEFAULT_COMMISSION_BPS,
            pending_rewards: Amount::ZERO,
            status: StakeStatus::Active,
            registered_at_block: 0,
        }
    }

    /// Retorna únicamente la porción de auto-stake respaldada por depósitos UTXO reales (retirable/reciclable).
    #[inline]
    pub fn withdrawable_bonded_amount(&self) -> Amount {
        self.bonded_amount
            .checked_sub(self.genesis_non_withdrawable_stake)
            .unwrap_or(Amount::ZERO)
    }

    /// Stake efectivo total que respalda a este validador (auto-stake + delegaciones).
    #[inline]
    pub fn total_effective_stake(&self) -> Amount {
        self.bonded_amount.saturating_add(self.delegated_amount)
    }

    /// Comprueba si el candidato es elegible para ser seleccionado en el comité BFT.
    #[inline]
    pub fn is_eligible(&self) -> bool {
        self.status == StakeStatus::Active && self.bonded_amount >= MINIMUM_VALIDATOR_STAKE
    }

    /// Inicia el proceso de retiro (unbonding).
    pub fn begin_unbonding(&mut self, current_block: u64) {
        self.status = StakeStatus::Unbonding {
            release_block: current_block.saturating_add(UNBONDING_PERIOD_BLOCKS),
        };
    }

    /// Aplica una penalización (slashing) por equivocación o ataque bizantino.
    pub fn slash(&mut self, penalty: Amount) -> Amount {
        if penalty >= self.bonded_amount {
            let full = self.bonded_amount;
            self.bonded_amount = Amount::ZERO;
            self.status = StakeStatus::Slashed;
            full
        } else {
            self.bonded_amount = self.bonded_amount.checked_sub(penalty).unwrap_or(Amount::ZERO);
            if self.bonded_amount < MINIMUM_VALIDATOR_STAKE {
                self.status = StakeStatus::Slashed;
            }
            penalty
        }
    }
}
