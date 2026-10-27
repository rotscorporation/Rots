//! Conjunto UTXO en memoria con prevención de doble gasto y cálculo de comisiones.

use std::collections::{HashMap, HashSet};
use rots_crypto_hash::{hash512_with_domain, Hash512, MerkleTree512, DOMAIN_STATE_COMMITMENT};
use rots_crypto_zk::RangeProof;
use rots_tx::{OutPoint, Transaction};
use rots_types::{Amount, BlockHeight};

use crate::entry::UtxoEntry;
use crate::error::UtxoError;
use crate::verifier::TxVerifier;

/// Estado del libro mayor basado en el conjunto no gastado (UTXO set).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UtxoSet {
    entries: HashMap<OutPoint, UtxoEntry>,
}

impl UtxoSet {
    /// Inicializa un conjunto UTXO vacío.
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Inserta directamente un UTXO en el conjunto.
    pub fn insert(&mut self, outpoint: OutPoint, entry: UtxoEntry) {
        self.entries.insert(outpoint, entry);
    }

    /// Inserta un UTXO retornando Result para interoperabilidad con pruebas y APIs.
    pub fn add_utxo(&mut self, outpoint: OutPoint, entry: UtxoEntry) -> Result<(), UtxoError> {
        self.entries.insert(outpoint, entry);
        Ok(())
    }

    /// Calcula el saldo acumulado para una dirección pública específica.
    pub fn get_balance(&self, address: &rots_crypto_hash::Hash512) -> Amount {
        let mut total = Amount::ZERO;
        for entry in self.entries.values() {
            if &entry.output.recipient_pubkey_hash == address {
                total = total.saturating_add(entry.output.amount);
            }
        }
        total
    }

    /// Retorna la lista de outpoints y montos no gastados pertenecientes a una dirección.
    pub fn get_utxos_for_address(&self, address: &rots_crypto_hash::Hash512) -> Vec<(OutPoint, Amount)> {
        let mut results = Vec::new();
        for (outpoint, entry) in &self.entries {
            if &entry.output.recipient_pubkey_hash == address {
                results.push((*outpoint, entry.output.amount));
            }
        }
        results
    }

    /// Remueve un UTXO del conjunto.
    pub fn remove(&mut self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        self.entries.remove(outpoint)
    }

    /// Consulta un UTXO sin removerlo.
    pub fn get(&self, outpoint: &OutPoint) -> Option<&UtxoEntry> {
        self.entries.get(outpoint)
    }

    /// Comprueba la existencia de un UTXO.
    pub fn contains(&self, outpoint: &OutPoint) -> bool {
        self.entries.contains_key(outpoint)
    }

    /// Número total de UTXOs vivos.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Comprueba si el conjunto está vacío.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Poda (prunes) todas las pruebas de rango de las salidas activas en memoria.
    ///
    /// Dado que las pruebas de rango ya han sido validadas en el momento de admisión en bloque/mempool
    /// y no forman parte del compromiso de estado (state_root), podarlas reduce masivamente el consumo
    /// de memoria RAM y el tamaño de snapshots sin alterar la validez de gastos futuros.
    pub fn prune_range_proofs(&mut self) {
        for entry in self.entries.values_mut() {
            entry.output.range_proof = None;
        }
    }

    /// Retorna una referencia a la tabla completa de entradas UTXO.
    pub fn entries(&self) -> &HashMap<OutPoint, UtxoEntry> {
        &self.entries
    }

    /// Retorna un iterador sobre los pares (OutPoint, UtxoEntry) del conjunto.
    pub fn iter(&self) -> impl Iterator<Item = (&OutPoint, &UtxoEntry)> {
        self.entries.iter()
    }

    /// Calcula la raíz criptográfica de estado (state_root) del conjunto UTXO de forma determinista
    /// utilizando MerkleTree512 con separación estricta de dominios (DOMAIN_STATE_COMMITMENT).
    pub fn state_root(&self) -> Hash512 {
        if self.entries.is_empty() {
            return Hash512::ZERO;
        }

        // Ordenamos determinísticamente por OutPoint (tx_id, index)
        let mut sorted_outpoints: Vec<&OutPoint> = self.entries.keys().collect();
        sorted_outpoints.sort_by_key(|a| (a.tx_id, a.index));

        let mut leaf_hashes = Vec::with_capacity(sorted_outpoints.len());
        for outpoint in sorted_outpoints {
            let entry = &self.entries[outpoint];
            let mut buf = Vec::with_capacity(182);
            buf.extend_from_slice(outpoint.tx_id.as_bytes());
            buf.extend_from_slice(&outpoint.index.to_le_bytes());
            buf.extend_from_slice(&entry.output.amount.as_atomic().to_le_bytes());
            buf.extend_from_slice(entry.output.recipient_pubkey_hash.as_bytes());
            buf.extend_from_slice(&entry.block_height.as_u64().to_le_bytes());
            buf.push(if entry.is_coinbase { 1u8 } else { 0u8 });

            if let Some(ref comm) = entry.output.commitment {
                buf.push(1u8);
                buf.extend_from_slice(&comm.to_bytes());
            } else {
                buf.push(0u8);
            }

            leaf_hashes.push(hash512_with_domain(DOMAIN_STATE_COMMITMENT, &buf));
        }

        MerkleTree512::from_leaves(&leaf_hashes)
            .map(|tree| tree.root())
            .unwrap_or(Hash512::ZERO)
    }

    /// Calcula la oferta total en circulación sumando los montos de todos los UTXOs activos.
    pub fn total_circulating_supply(&self) -> Amount {
        let mut total = Amount::ZERO;
        for entry in self.entries.values() {
            total = total.saturating_add(entry.output.amount);
        }
        total
    }

    /// Valida una transacción regular contra el conjunto UTXO actual sin modificar el estado.
    /// Retorna la comisión calculada (`total_inputs - total_outputs`).
    pub fn validate_transaction(
        &self,
        tx: &Transaction,
        current_height: BlockHeight,
    ) -> Result<Amount, UtxoError> {
        if tx.is_coinbase() {
            return Err(UtxoError::InvalidBlockCoinbaseRule);
        }

        // Prevención de doble gasto dentro de la misma transacción
        let mut seen_inputs = HashSet::new();
        for input in &tx.inputs {
            if !seen_inputs.insert(input.previous_outpoint) {
                return Err(UtxoError::DoubleSpendAttempt(input.previous_outpoint));
            }
        }

        let mut total_inputs = Amount::ZERO;
        let mut any_input_confidential = false;

        // Verificamos cada entrada
        for (idx, input) in tx.inputs.iter().enumerate() {
            let utxo = self
                .entries
                .get(&input.previous_outpoint)
                .ok_or(UtxoError::UtxoNotFound(input.previous_outpoint))?;

            if utxo.output.is_confidential() {
                any_input_confidential = true;
            }

            TxVerifier::verify_input_authorization(
                tx,
                idx,
                input,
                utxo,
                current_height,
            )?;

            total_inputs = total_inputs
                .checked_add(utxo.output.amount)
                .map_err(|_| UtxoError::InvalidFeeCalculation)?;
        }

        let is_confidential_tx = tx.is_confidential() || any_input_confidential;

        // Validación de confidencialidad Zero-Knowledge si la transacción es confidencial
        if is_confidential_tx {
            // 1. Cada salida confidencial DEBE tener una prueba de rango RangeProof válida (verificación por lotes)
            let mut range_batch = Vec::new();
            for (idx, out) in tx.outputs.iter().enumerate() {
                if let (Some(ref comm), Some(ref proof)) = (&out.commitment, &out.range_proof) {
                    range_batch.push((proof, comm));
                } else if out.is_confidential() {
                    return Err(UtxoError::ConfidentialVerificationFailed(format!(
                        "Salida confidencial #{idx} carece de prueba de rango"
                    )));
                }
            }

            if !range_batch.is_empty() {
                RangeProof::batch_verify(&range_batch).map_err(|e| {
                    UtxoError::ConfidentialVerificationFailed(format!(
                        "Verificación por lotes de Range Proofs falló: {e}"
                    ))
                })?;
            }

            // 2. Toda transacción confidencial DEBE incluir obligatoriamente una firma de exceso Schnorr (excess_signature)
            let excess_sig = tx.excess_signature.as_ref().ok_or_else(|| {
                UtxoError::ConfidentialVerificationFailed(
                    "Transacción confidencial rechazada: requiere obligatoriamente una firma de exceso Schnorr (excess_signature) para certificar la conservación homomórfica de saldo sin inflación".into(),
                )
            })?;

            // 3. Verificar conservación de balance homomórfico: sum(C_in) - sum(C_out) - Fee*G = Delta_r * H
            let mut input_commitments = Vec::with_capacity(tx.inputs.len());
            for input in &tx.inputs {
                let utxo = self.entries.get(&input.previous_outpoint).unwrap();
                if let Some(ref comm) = utxo.output.commitment {
                    input_commitments.push(*comm);
                } else {
                    input_commitments.push(rots_crypto_zk::PedersenCommitment::commit_public(
                        utxo.output.amount.as_allianz(),
                    ));
                }
            }

            let mut output_commitments = Vec::new();
            let mut explicit_fee = Amount::ZERO;

            for out in &tx.outputs {
                if out.recipient_pubkey_hash.is_zero() && !out.is_confidential() {
                    explicit_fee = explicit_fee.saturating_add(out.amount);
                } else if let Some(ref comm) = out.commitment {
                    output_commitments.push(*comm);
                } else {
                    output_commitments.push(rots_crypto_zk::PedersenCommitment::commit_public(
                        out.amount.as_allianz(),
                    ));
                }
            }

            let sighash = tx.sighash(0).map_err(|e| {
                UtxoError::SignatureVerificationFailed(format!("Error sighash ZK: {e}"))
            })?;

            rots_crypto_zk::verify_transaction_balance(
                &input_commitments,
                &output_commitments,
                explicit_fee.as_allianz(),
                excess_sig,
                sighash.as_bytes(),
            )
            .map_err(|e| UtxoError::ConfidentialVerificationFailed(format!("Conservación de balance ZK fallida: {e}")))?;

            if total_inputs < explicit_fee {
                return Err(UtxoError::InsufficientFunds {
                    total_inputs: total_inputs.as_atomic(),
                    total_outputs: explicit_fee.as_atomic(),
                });
            }

            return Ok(explicit_fee);
        }

        // Calculamos total de salidas explícitas
        let total_outputs = tx
            .total_output_amount()
            .map_err(|_| UtxoError::InvalidFeeCalculation)?;

        if total_inputs < total_outputs {
            return Err(UtxoError::InsufficientFunds {
                total_inputs: total_inputs.as_atomic(),
                total_outputs: total_outputs.as_atomic(),
            });
        }

        let fee = total_inputs
            .checked_sub(total_outputs)
            .map_err(|_| UtxoError::InvalidFeeCalculation)?;

        Ok(fee)
    }

    /// Aplica una transacción regular al conjunto UTXO consumiendo entradas y creando nuevas salidas.
    pub fn apply_transaction(
        &mut self,
        tx: &Transaction,
        current_height: BlockHeight,
    ) -> Result<Amount, UtxoError> {
        let fee = self.validate_transaction(tx, current_height)?;

        // Consumir entradas
        for input in &tx.inputs {
            self.entries.remove(&input.previous_outpoint);
        }

        // Crear nuevas salidas
        let tx_id = tx.tx_id();
        for (index, output) in tx.outputs.iter().enumerate() {
            if output.recipient_pubkey_hash.is_zero() && !output.is_confidential() {
                // Es salida de comisión explícita a la red/minero, no se almacena como UTXO gastable
                continue;
            }
            let outpoint = OutPoint::new(tx_id, index as u32);
            let entry = UtxoEntry::new_regular(output.clone(), current_height);
            self.entries.insert(outpoint, entry);
        }

        Ok(fee)
    }

    /// Inserta las salidas de una transacción Coinbase ya validada.
    pub fn apply_coinbase(&mut self, coinbase_tx: &Transaction, height: BlockHeight) {
        let tx_id = coinbase_tx.tx_id();
        for (index, output) in coinbase_tx.outputs.iter().enumerate() {
            let outpoint = OutPoint::new(tx_id, index as u32);
            let entry = UtxoEntry::new_coinbase(output.clone(), height);
            self.entries.insert(outpoint, entry);
        }
    }
}
