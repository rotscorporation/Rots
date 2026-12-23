//! Estado consolidado de balance de cuentas (Account-Based Ledger State) para ROTS.
//!
//! Implementa la consolidación de saldos del modelo de cuentas (Opción 2), permitiendo
//! consultas de balance en $\mathcal{O}(1)$ para más de 1.000 millones de billeteras,
//! verificación estricta de nonce secuencial (anti-replay) y cálculo determinista del
//! State Root post-cuántico BLAKE3-512.

use std::collections::HashMap;

use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_types::{Amount, BlockHeight};

use crate::error::UtxoError;
use crate::set::UtxoSet;

/// Dominio de separación criptográfica para el cálculo del State Root de Cuentas.
pub const DOMAIN_ACCOUNT_STATE_ROOT: &[u8] = b"ROTS-ACCOUNT-STATE-ROOT-V1";

/// Registro compacto de una cuenta consolidada en el libro mayor (32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct AccountEntry {
    /// Saldo consolidado acumulado en unidades atómicas.
    pub balance: Amount,
    /// Contador secuencial de transacciones para protección anti-replay.
    pub sequence_nonce: u64,
    /// Altura del bloque más reciente en que esta cuenta tuvo un movimiento de fondos.
    pub last_updated_height: BlockHeight,
}

impl AccountEntry {
    /// Tamaño serializado exacto de una entrada de cuenta (16B + 8B + 8B = 32 bytes).
    pub const SERIALIZED_SIZE: usize = 16 + 8 + 8;

    /// Crea un nuevo registro de cuenta.
    pub fn new(balance: Amount, sequence_nonce: u64, last_updated_height: BlockHeight) -> Self {
        Self {
            balance,
            sequence_nonce,
            last_updated_height,
        }
    }

    /// Serializa la entrada de cuenta a exactamente 32 bytes en formato little-endian.
    pub fn to_bytes(&self) -> [u8; Self::SERIALIZED_SIZE] {
        let mut buf = [0u8; Self::SERIALIZED_SIZE];
        buf[0..16].copy_from_slice(&self.balance.as_atomic().to_le_bytes());
        buf[16..24].copy_from_slice(&self.sequence_nonce.to_le_bytes());
        buf[24..32].copy_from_slice(&self.last_updated_height.as_u64().to_le_bytes());
        buf
    }

    /// Deserializa la entrada de cuenta desde un slice exacto de 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, UtxoError> {
        if bytes.len() != Self::SERIALIZED_SIZE {
            return Err(UtxoError::SerializationError(format!(
                "Longitud inválida para AccountEntry: requeridos {}, encontrados {}",
                Self::SERIALIZED_SIZE,
                bytes.len()
            )));
        }

        let balance_atomic = u128::from_le_bytes(
            bytes[0..16]
                .try_into()
                .map_err(|_| UtxoError::SerializationError("Error al leer balance".to_string()))?,
        );
        let sequence_nonce = u64::from_le_bytes(
            bytes[16..24]
                .try_into()
                .map_err(|_| UtxoError::SerializationError("Error al leer sequence_nonce".to_string()))?,
        );
        let height_u64 = u64::from_le_bytes(
            bytes[24..32]
                .try_into()
                .map_err(|_| UtxoError::SerializationError("Error al leer last_updated_height".to_string()))?,
        );

        let balance = Amount::from_atomic(balance_atomic);
        let last_updated_height = BlockHeight::new(height_u64);

        Ok(Self {
            balance,
            sequence_nonce,
            last_updated_height,
        })
    }
}

/// Estado global del libro mayor consolidado de cuentas.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct AccountLedgerState {
    /// Tabla de cuentas indexada por hash de clave pública (dirección de cuenta).
    accounts: HashMap<Hash512, AccountEntry>,
    /// Saldo total consolidado en circulación en el libro mayor.
    total_balance: Amount,
    /// Última altura de bloque procesada en el estado.
    last_height: BlockHeight,
}

impl AccountLedgerState {
    /// Crea un nuevo estado consolidado vacío en el bloque génesis.
    pub fn new() -> Self {
        Self {
            accounts: HashMap::new(),
            total_balance: Amount::ZERO,
            last_height: BlockHeight::new(0),
        }
    }

    /// Inicializa un estado consolidado a partir de un mapa de cuentas y una altura de bloque.
    pub fn with_accounts(accounts: HashMap<Hash512, AccountEntry>, last_height: BlockHeight) -> Self {
        let mut total = Amount::ZERO;
        for entry in accounts.values() {
            total = total.saturating_add(entry.balance);
        }
        Self {
            accounts,
            total_balance: total,
            last_height,
        }
    }

    /// Retorna una referencia a la entrada de una cuenta si existe en el estado.
    pub fn get_account(&self, address: &Hash512) -> Option<&AccountEntry> {
        self.accounts.get(address)
    }

    /// Retorna el saldo consolidado de una cuenta en $\mathcal{O}(1)$.
    /// Si la cuenta no existe en el estado, retorna `Amount::ZERO`.
    pub fn get_balance(&self, address: &Hash512) -> Amount {
        self.accounts
            .get(address)
            .map(|acc| acc.balance)
            .unwrap_or(Amount::ZERO)
    }

    /// Retorna el nonce secuencial actual de la cuenta para validar la siguiente transacción.
    /// Si la cuenta no existe, retorna 0.
    pub fn get_nonce(&self, address: &Hash512) -> u64 {
        self.accounts
            .get(address)
            .map(|acc| acc.sequence_nonce)
            .unwrap_or(0)
    }

    /// Retorna la altura del último movimiento de la cuenta si existe.
    pub fn get_last_updated_height(&self, address: &Hash512) -> Option<BlockHeight> {
        self.accounts.get(address).map(|acc| acc.last_updated_height)
    }

    /// Cantidad total de cuentas activas registradas en el estado.
    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    /// Saldo total consolidado en el libro mayor.
    pub fn total_balance(&self) -> Amount {
        self.total_balance
    }

    /// Altura del último bloque procesado por el estado.
    pub fn last_height(&self) -> BlockHeight {
        self.last_height
    }

    /// Referencia de solo lectura al mapa interno de cuentas.
    pub fn accounts(&self) -> &HashMap<Hash512, AccountEntry> {
        &self.accounts
    }

    /// Acredita fondos a una cuenta de destino.
    /// Si la cuenta no existe, se crea con balance inicial, nonce 0 y la altura dada.
    pub fn credit(
        &mut self,
        address: &Hash512,
        amount: Amount,
        height: BlockHeight,
    ) -> Result<(), UtxoError> {
        if amount == Amount::ZERO {
            return Ok(());
        }

        // Validación previa sin mutación para garantizar atomicidad estricta ante desbordamiento
        let new_total = self
            .total_balance
            .checked_add(amount)
            .map_err(|_| UtxoError::AccountArithmeticOverflow)?;

        let current_balance = self
            .accounts
            .get(address)
            .map(|e| e.balance)
            .unwrap_or(Amount::ZERO);
        let new_balance = current_balance
            .checked_add(amount)
            .map_err(|_| UtxoError::AccountArithmeticOverflow)?;

        let entry = self.accounts.entry(*address).or_insert_with(|| AccountEntry {
            balance: Amount::ZERO,
            sequence_nonce: 0,
            last_updated_height: height,
        });

        entry.balance = new_balance;
        entry.last_updated_height = height;
        self.total_balance = new_total;

        if height > self.last_height {
            self.last_height = height;
        }

        Ok(())
    }

    /// Debita fondos de una cuenta de origen con validación estricta de nonce y saldo disponible.
    pub fn debit(
        &mut self,
        address: &Hash512,
        amount: Amount,
        expected_nonce: u64,
        height: BlockHeight,
    ) -> Result<(), UtxoError> {
        let entry = self
            .accounts
            .get(address)
            .ok_or(UtxoError::AccountNotFound(*address))?;

        if entry.sequence_nonce != expected_nonce {
            return Err(UtxoError::InvalidAccountNonce {
                expected: entry.sequence_nonce,
                received: expected_nonce,
            });
        }

        if entry.balance < amount {
            return Err(UtxoError::InsufficientAccountBalance {
                available: entry.balance.as_atomic(),
                required: amount.as_atomic(),
            });
        }

        let new_balance = entry
            .balance
            .checked_sub(amount)
            .map_err(|_| UtxoError::AccountArithmeticOverflow)?;
        let new_nonce = entry
            .sequence_nonce
            .checked_add(1)
            .ok_or(UtxoError::AccountArithmeticOverflow)?;
        let new_total = self
            .total_balance
            .checked_sub(amount)
            .map_err(|_| UtxoError::AccountArithmeticOverflow)?;

        let entry_mut = self.accounts.get_mut(address).unwrap();
        entry_mut.balance = new_balance;
        entry_mut.sequence_nonce = new_nonce;
        entry_mut.last_updated_height = height;
        self.total_balance = new_total;

        if height > self.last_height {
            self.last_height = height;
        }

        Ok(())
    }

    /// Aplica una transferencia atómica de una cuenta a otra, incluyendo comisión de red.
    pub fn apply_transfer(
        &mut self,
        sender: &Hash512,
        recipient: &Hash512,
        amount: Amount,
        fee: Amount,
        expected_nonce: u64,
        height: BlockHeight,
    ) -> Result<(), UtxoError> {
        let total_required = amount
            .checked_add(fee)
            .map_err(|_| UtxoError::AccountArithmeticOverflow)?;

        // Validación previa sin mutación para garantizar atomicidad estricta
        {
            let sender_entry = self
                .accounts
                .get(sender)
                .ok_or(UtxoError::AccountNotFound(*sender))?;

            if sender_entry.sequence_nonce != expected_nonce {
                return Err(UtxoError::InvalidAccountNonce {
                    expected: sender_entry.sequence_nonce,
                    received: expected_nonce,
                });
            }

            if sender_entry.balance < total_required {
                return Err(UtxoError::InsufficientAccountBalance {
                    available: sender_entry.balance.as_atomic(),
                    required: total_required.as_atomic(),
                });
            }

            sender_entry
                .sequence_nonce
                .checked_add(1)
                .ok_or(UtxoError::AccountArithmeticOverflow)?;

            if sender != recipient {
                if let Some(recipient_entry) = self.accounts.get(recipient) {
                    recipient_entry
                        .balance
                        .checked_add(amount)
                        .map_err(|_| UtxoError::AccountArithmeticOverflow)?;
                }
            }

            self.total_balance
                .checked_sub(fee)
                .map_err(|_| UtxoError::AccountArithmeticOverflow)?;
        }

        // Ejecución de débito en emisor
        let sender_entry = self.accounts.get_mut(sender).unwrap();
        sender_entry.balance = sender_entry
            .balance
            .checked_sub(total_required)
            .map_err(|_| UtxoError::AccountArithmeticOverflow)?;
        sender_entry.sequence_nonce = sender_entry
            .sequence_nonce
            .checked_add(1)
            .ok_or(UtxoError::AccountArithmeticOverflow)?;
        sender_entry.last_updated_height = height;

        // Ejecución de crédito en receptor (consistente con credit(): no crear cuentas vacías con monto 0)
        if !amount.is_zero() {
            let recipient_entry = self.accounts.entry(*recipient).or_insert_with(|| AccountEntry {
                balance: Amount::ZERO,
                sequence_nonce: 0,
                last_updated_height: height,
            });
            recipient_entry.balance = recipient_entry
                .balance
                .checked_add(amount)
                .map_err(|_| UtxoError::AccountArithmeticOverflow)?;
            recipient_entry.last_updated_height = height;
        }

        // Disminución de balance total por la comisión consumida
        self.total_balance = self
            .total_balance
            .checked_sub(fee)
            .map_err(|_| UtxoError::AccountArithmeticOverflow)?;

        if height > self.last_height {
            self.last_height = height;
        }

        Ok(())
    }

    /// Consolida el conjunto UTXO en memoria en el modelo de cuentas (Account State).
    /// Agrupa todas las salidas no gastadas por hash de clave pública de destino de forma determinista.
    pub fn consolidate_from_utxo_set(&mut self, utxo_set: &UtxoSet, height: BlockHeight) {
        for acc in self.accounts.values_mut() {
            acc.balance = Amount::ZERO;
            if acc.sequence_nonce == 0 {
                acc.last_updated_height = BlockHeight::new(0);
            }
        }

        for (_outpoint, entry) in utxo_set.entries() {
            if entry.output.is_confidential() || entry.output.amount.is_zero() {
                continue;
            }
            let addr = entry.output.recipient_pubkey_hash;
            let amount = entry.output.amount;

            let acc = self.accounts.entry(addr).or_insert_with(|| AccountEntry {
                balance: Amount::ZERO,
                sequence_nonce: 0,
                last_updated_height: entry.block_height,
            });

            acc.balance = acc.balance.saturating_add(amount);
            if entry.block_height > acc.last_updated_height {
                acc.last_updated_height = entry.block_height;
            }
        }

        // Eliminar cuentas con saldo cero y nonce cero para garantizar state_root determinista
        self.accounts
            .retain(|_, acc| !acc.balance.is_zero() || acc.sequence_nonce > 0);

        let mut total = Amount::ZERO;
        for entry in self.accounts.values() {
            total = total.saturating_add(entry.balance);
        }
        self.total_balance = total;
        self.last_height = height;
    }

    /// Consolida el estado de cuentas desde un `UtxoOverlay` sin clonar el `UtxoSet` base.
    pub fn consolidate_from_utxo_overlay(
        &mut self,
        overlay: &crate::overlay::UtxoOverlay<'_>,
        height: BlockHeight,
    ) {
        for acc in self.accounts.values_mut() {
            acc.balance = Amount::ZERO;
            if acc.sequence_nonce == 0 {
                acc.last_updated_height = BlockHeight::new(0);
            }
        }

        for (_outpoint, entry) in overlay.iter_live_entries() {
            if entry.output.is_confidential() || entry.output.amount.is_zero() {
                continue;
            }
            let addr = entry.output.recipient_pubkey_hash;
            let amount = entry.output.amount;

            let acc = self.accounts.entry(addr).or_insert_with(|| AccountEntry {
                balance: Amount::ZERO,
                sequence_nonce: 0,
                last_updated_height: entry.block_height,
            });

            acc.balance = acc.balance.saturating_add(amount);
            if entry.block_height > acc.last_updated_height {
                acc.last_updated_height = entry.block_height;
            }
        }

        self.accounts
            .retain(|_, acc| !acc.balance.is_zero() || acc.sequence_nonce > 0);

        let mut total = Amount::ZERO;
        for entry in self.accounts.values() {
            total = total.saturating_add(entry.balance);
        }
        self.total_balance = total;
        self.last_height = height;
    }

    /// Calcula la raíz criptográfica de estado (State Root) determinista sobre todas las cuentas.
    ///
    /// Algoritmo:
    /// 1. Ordena las claves públicas (Hash512) lexicográficamente de forma canónica.
    /// 2. Hashea secuencialmente con el dominio de separación DOMAIN_ACCOUNT_STATE_ROOT
    ///    cada par (dirección, balance, nonce, last_updated_height).
    pub fn compute_state_root(&self) -> Hash512 {
        if self.accounts.is_empty() {
            return hash512_with_domain(DOMAIN_ACCOUNT_STATE_ROOT, b"EMPTY_ACCOUNT_STATE");
        }

        let mut sorted_keys: Vec<&Hash512> = self.accounts.keys().collect();
        sorted_keys.sort();

        let mut payload = Vec::with_capacity(sorted_keys.len() * (64 + AccountEntry::SERIALIZED_SIZE));
        for key in sorted_keys {
            let entry = &self.accounts[key];
            payload.extend_from_slice(key.as_bytes());
            payload.extend_from_slice(&entry.to_bytes());
        }

        hash512_with_domain(DOMAIN_ACCOUNT_STATE_ROOT, &payload)
    }
}
