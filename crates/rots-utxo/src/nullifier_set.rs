//! Registro Global de Nullifiers Post-Cuánticos Gastados (NullifierSet).
//!
//! Previene matemáticamente el doble gasto de salidas confidenciales anónimas
//! manteniendo el registro inmutable de todos los `PqcNullifier` consumidos.

use std::collections::HashSet;
use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_crypto_zk::PqcNullifier;
use crate::error::UtxoError;

/// Dominio de separación para el compromiso de estado de los Nullifiers gastados
pub const DOMAIN_NULLIFIER_SET_ROOT: &[u8] = b"ROTS-PQC-NULLIFIER-SET-ROOT-V1";

/// Conjunto en memoria de Nullifiers gastados.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NullifierSet {
    spent: HashSet<PqcNullifier>,
}

impl NullifierSet {
    /// Inicializa un conjunto de Nullifiers vacío.
    pub fn new() -> Self {
        Self {
            spent: HashSet::new(),
        }
    }

    /// Comprueba si un Nullifier ya fue gastado en la red.
    pub fn is_spent(&self, nullifier: &PqcNullifier) -> bool {
        self.spent.contains(nullifier)
    }

    /// Registra un Nullifier como gastado.
    ///
    /// Si el Nullifier ya existía, aborta inmediatamente con `UtxoError::NullifierAlreadySpent`.
    pub fn mark_spent(&mut self, nullifier: PqcNullifier) -> Result<(), UtxoError> {
        if self.spent.contains(&nullifier) {
            return Err(UtxoError::NullifierAlreadySpent(nullifier));
        }
        self.spent.insert(nullifier);
        Ok(())
    }

    /// Remueve un Nullifier (utilizado exclusivamente en reorganizaciones de cadena / rollback).
    pub fn unmark_spent(&mut self, nullifier: &PqcNullifier) -> bool {
        self.spent.remove(nullifier)
    }

    /// Retorna un iterador sobre los Nullifiers gastados.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = &PqcNullifier> {
        self.spent.iter()
    }

    /// Retorna la cantidad total de Nullifiers gastados registrados.
    pub fn len(&self) -> usize {
        self.spent.len()
    }

    /// Comprueba si el conjunto está vacío.
    pub fn is_empty(&self) -> bool {
        self.spent.is_empty()
    }

    /// Calcula un compromiso criptográfico determinista (Hash512) sobre el conjunto de Nullifiers gastados.
    pub fn compute_root(&self) -> Hash512 {
        if self.spent.is_empty() {
            return Hash512::from_bytes([0u8; 64]);
        }

        let mut sorted: Vec<&PqcNullifier> = self.spent.iter().collect();
        sorted.sort_unstable();

        let mut data = Vec::with_capacity(sorted.len() * 64);
        for nullifier in sorted {
            data.extend_from_slice(nullifier.as_bytes());
        }

        hash512_with_domain(DOMAIN_NULLIFIER_SET_ROOT, &data)
    }
}
