//! Gestor de Reserva de Emisión Reciclada (Recycled Supply Pool) para ROTS.
//!
//! Permite que las monedas confiscadas por penalización (slashing) regresen al fondo
//! de emisión determinista en lugar de perderse en el vacío, garantizando que el suministro
//! en circulación converja incondicionalmente a los 100.000.000 de tokens pautados.

use rots_types::{Amount, BlockHeight};

use crate::constants::MAX_SUPPLY_ALLIANZ;
use crate::error::MonetaryError;

/// Gestor de la reserva de monedas recicladas por penalización (slashing).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RecycledSupplyPool {
    /// Total de fondos confiscados acumulados pendientes de redistribución.
    unreleased_recycled: Amount,
    /// Total histórico acumulado de fondos reinyectados en subsidios de bloque.
    total_reissued: Amount,
}

impl RecycledSupplyPool {
    /// Inicializa un nuevo pool de reciclaje con balance cero.
    pub const fn new() -> Self {
        Self {
            unreleased_recycled: Amount::ZERO,
            total_reissued: Amount::ZERO,
        }
    }

    /// Deposita fondos provenientes de una penalización (slashing) en la reserva de emisión futura,
    /// verificando que nunca exceda el techo absoluto de suministro (`MAX_SUPPLY_ALLIANZ`).
    pub fn deposit_slashed(&mut self, amount: Amount) -> Result<(), MonetaryError> {
        let next = self
            .unreleased_recycled
            .checked_add(amount)
            .map_err(|_| MonetaryError::MathOverflow)?;
        if next.as_allianz() > MAX_SUPPLY_ALLIANZ {
            return Err(MonetaryError::SupplyCeilingExceeded {
                current: next.as_allianz(),
                max: MAX_SUPPLY_ALLIANZ,
            });
        }
        self.unreleased_recycled = next;
        Ok(())
    }

    /// Calcula y deduce la porción de reciclaje correspondiente para un bloque dado `height`.
    ///
    /// - Para $h = 0$ (Génesis): no se libera nada (lanzamiento justo intacto).
    /// - Para $0 < h \le H_{\max}$: se distribuye uniformemente en partes iguales entre los bloques restantes:
    ///   $\Delta R = \lfloor \frac{\text{unreleased}}{\text{remaining}} \rfloor$.
    /// - Para $h > H_{\max}$ (post-2050): goteo suave constante de los fondos remanentes.
    pub fn release_for_block(
        &mut self,
        height: BlockHeight,
        total_blocks: BlockHeight,
    ) -> Result<Amount, MonetaryError> {
        let h = height.as_u64();
        let total = total_blocks.as_u64();

        if total == 0 {
            return Err(MonetaryError::InvalidBlockParameters);
        }

        if h == 0 || self.unreleased_recycled.is_zero() {
            return Ok(Amount::ZERO);
        }

        let to_release = if h <= total {
            let remaining_blocks = (total - h + 1) as u128;
            let atomic = self.unreleased_recycled.as_atomic() / remaining_blocks;
            Amount::from_atomic(atomic)
        } else {
            // Período de extensión post-2050: goteo controlado del saldo remanente
            let atomic = (self.unreleased_recycled.as_atomic() / 10_000).max(1);
            Amount::from_atomic(atomic.min(self.unreleased_recycled.as_atomic()))
        };

        if to_release > self.unreleased_recycled {
            let final_amount = self.unreleased_recycled;
            self.unreleased_recycled = Amount::ZERO;
            self.total_reissued = self
                .total_reissued
                .checked_add(final_amount)
                .map_err(|_| MonetaryError::MathOverflow)?;
            return Ok(final_amount);
        }

        self.unreleased_recycled = self
            .unreleased_recycled
            .checked_sub(to_release)
            .map_err(|_| MonetaryError::MathOverflow)?;

        self.total_reissued = self
            .total_reissued
            .checked_add(to_release)
            .map_err(|_| MonetaryError::MathOverflow)?;

        Ok(to_release)
    }

    /// Retorna los fondos actualmente retenidos en la reserva pendientes de redistribución.
    #[inline]
    pub const fn unreleased_amount(&self) -> Amount {
        self.unreleased_recycled
    }

    /// Retorna el acumulado histórico de fondos ya reincorporados a bloques.
    #[inline]
    pub const fn total_reissued(&self) -> Amount {
        self.total_reissued
    }
}
