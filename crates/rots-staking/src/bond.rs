//! Modelado de depósitos en garantía (Stake bonds) y candidatos a validador.

use rots_crypto_hash::Hash512;
use rots_types::Amount;

/// Depósito mínimo obligatorio para registrarse como candidato a validador (10.000 Rots).
pub const MINIMUM_VALIDATOR_STAKE: Amount = Amount::from_atomic(10_000 * Amount::ATOMIC_UNITS_PER_TOKEN);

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

/// Registro de un candidato a validador en la red abierta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorCandidate {
    /// Identificador del validador (Hash512 de su clave pública post-cuántica).
    pub validator_id: Hash512,
    /// Clave pública post-cuántica en formato serializado.
    pub public_key: Vec<u8>,
    /// Cantidad de tokens Rots depositados en garantía.
    pub bonded_amount: Amount,
    /// Estado actual del stake.
    pub status: StakeStatus,
    /// Altura de bloque en que fue registrado.
    pub registered_at_block: u64,
}

impl ValidatorCandidate {
    /// Crea un nuevo candidato a validador con estado activo.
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
            status: StakeStatus::Active,
            registered_at_block,
        }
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
