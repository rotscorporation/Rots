//! Capa de vista transaccional superpuesta (`UtxoOverlay`) completa para simulación especulativa
//! sin clonación del `UtxoSet` base, con equivalencia criptográfica bit-a-bit en `state_root()`.

use std::collections::{BTreeMap, HashMap, HashSet};
use rots_consensus_types::{CrossShardReceipt, ProvenCrossShardReceipt, ShardId};
use rots_crypto_hash::{hash512_with_domain, Hash512, MerkleTree512, DOMAIN_STATE_COMMITMENT};
use rots_crypto_zk::{
    BatchSigAir, BatchSigPublicItem, BatchSignatureProof, PedersenCommitment, PqcNullifier,
    RangeProof, XmssPublicKey,
};
use rots_monetary::BlockRewardCalculator;
use rots_tx::{CompactInputRef, OutPoint, Transaction, TxOutput};
use rots_types::{Amount, BlockHeight};

use crate::account_index::AccountIndexRegistry;
use crate::entry::UtxoEntry;
use crate::error::UtxoError;
use crate::set::{UtxoSet, DOMAIN_CONSUMED_RECEIPTS_ROOT};
use crate::shard_partition::shard_of_address;
use crate::verifier::{decode_xmss_aggregated_marker, is_xmss_public_key, TxVerifier};

/// Vista superpuesta de deltas completos sobre un conjunto UTXO base (`&'a UtxoSet`),
/// evitando `utxo_set.clone()` en validación y propuesta especulativa de bloques.
#[derive(Clone, Debug)]
pub struct UtxoOverlay<'a> {
    base: &'a UtxoSet,
    deltas: HashMap<OutPoint, Option<UtxoEntry>>,
    leaf_hash_deltas: BTreeMap<([u8; 64], u32), Option<Hash512>>,
    spent_nullifiers: HashSet<PqcNullifier>,
    spent_leaves: HashSet<u64>,
    added_leaves: Vec<(Hash512, PedersenCommitment, Hash512)>,
    consumed_receipts_added: HashSet<Hash512>,
    account_index_override: Option<AccountIndexRegistry>,
}

impl<'a> UtxoOverlay<'a> {
    /// Inicializa una nueva capa superpuesta sobre el conjunto UTXO base sin clonar `base`.
    pub fn new(base: &'a UtxoSet) -> Self {
        Self {
            base,
            deltas: HashMap::new(),
            leaf_hash_deltas: BTreeMap::new(),
            spent_nullifiers: HashSet::new(),
            spent_leaves: HashSet::new(),
            added_leaves: Vec::new(),
            consumed_receipts_added: HashSet::new(),
            account_index_override: None,
        }
    }

    #[inline]
    pub fn base(&self) -> &'a UtxoSet {
        self.base
    }

    /// Consulta una entrada en el overlay o en el conjunto base.
    pub fn get(&self, outpoint: &OutPoint) -> Option<&UtxoEntry> {
        if let Some(delta) = self.deltas.get(outpoint) {
            delta.as_ref()
        } else {
            self.base.get(outpoint)
        }
    }

    /// Comprueba la existencia de un outpoint no gastado en la vista.
    pub fn contains(&self, outpoint: &OutPoint) -> bool {
        self.get(outpoint).is_some()
    }

    /// Inserta una nueva entrada en el overlay actualizando su delta de hoja Merkle.
    pub fn insert(&mut self, outpoint: OutPoint, entry: UtxoEntry) {
        let leaf_hash = UtxoSet::compute_leaf_hash(&outpoint, &entry);
        let key = UtxoSet::cache_key(&outpoint);
        self.deltas.insert(outpoint, Some(entry));
        self.leaf_hash_deltas.insert(key, Some(leaf_hash));
    }

    /// Marca un outpoint como consumido en el delta del overlay.
    pub fn remove(&mut self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        if let Some(entry) = self.get(outpoint).cloned() {
            let key = UtxoSet::cache_key(outpoint);
            self.deltas.insert(*outpoint, None);
            if self.base.contains(outpoint) {
                self.leaf_hash_deltas.insert(key, None);
            } else {
                self.leaf_hash_deltas.remove(&key);
            }
            Some(entry)
        } else {
            None
        }
    }

    /// Itera sobre todas las entradas UTXO vivas resultantes de aplicar `deltas` sobre `base`.
    pub fn iter_live_entries(&self) -> impl Iterator<Item = (&OutPoint, &UtxoEntry)> {
        let base_live = self
            .base
            .entries()
            .iter()
            .filter(|(op, _)| !self.deltas.contains_key(*op));
        let delta_live = self
            .deltas
            .iter()
            .filter_map(|(op, entry_opt)| entry_opt.as_ref().map(|e| (op, e)));
        base_live.chain(delta_live)
    }

    /// Comprueba si un nullifier ya fue gastado en base o en el overlay.
    pub fn is_nullifier_spent(&self, nullifier: &PqcNullifier) -> bool {
        self.spent_nullifiers.contains(nullifier) || self.base.nullifier_set().is_spent(nullifier)
    }

    /// Marca un nullifier como gastado en el overlay.
    pub fn mark_nullifier_spent(&mut self, nullifier: PqcNullifier) {
        self.spent_nullifiers.insert(nullifier);
    }

    /// Comprueba si una hoja del acumulador ya fue gastada en base o en el overlay.
    pub fn is_leaf_spent(&self, leaf_index: u64) -> bool {
        self.spent_leaves.contains(&leaf_index) || self.base.is_leaf_spent(leaf_index)
    }

    /// Marca una hoja del acumulador como gastada en el overlay.
    pub fn mark_leaf_spent(&mut self, leaf_index: u64) {
        self.spent_leaves.insert(leaf_index);
    }

    /// Comprueba si un recibo cross-shard ya fue consumido en base o en el overlay.
    pub fn is_receipt_consumed(&self, receipt_id: &Hash512) -> bool {
        self.consumed_receipts_added.contains(receipt_id)
            || self.base.is_receipt_consumed(receipt_id)
    }

    /// Marca un recibo cross-shard como consumido en el overlay.
    pub fn mark_receipt_consumed(&mut self, receipt_id: Hash512) -> bool {
        if self.base.is_receipt_consumed(&receipt_id) {
            return false;
        }
        self.consumed_receipts_added.insert(receipt_id)
    }

    /// Encola una nueva hoja confidencial PQC (compromiso acumulador, Pedersen y propietario).
    pub fn push_leaf(
        &mut self,
        pqc_commitment: Hash512,
        pedersen: PedersenCommitment,
        owner: Hash512,
    ) {
        self.added_leaves.push((pqc_commitment, pedersen, owner));
    }

    fn get_pedersen_commitment_for_leaf(&self, leaf_index: u64) -> Option<PedersenCommitment> {
        let base_len = self.base.leaf_commitments().len() as u64;
        if leaf_index < base_len {
            self.base.get_pedersen_commitment_for_leaf(leaf_index)
        } else {
            let offset = (leaf_index - base_len) as usize;
            self.added_leaves.get(offset).map(|(_, p, _)| *p)
        }
    }

    fn get_leaf_owner(&self, leaf_index: u64) -> Option<Hash512> {
        let base_len = self.base.leaf_owners().len() as u64;
        if leaf_index < base_len {
            self.base.get_leaf_owner(leaf_index)
        } else {
            let offset = (leaf_index - base_len) as usize;
            self.added_leaves.get(offset).map(|(_, _, o)| *o)
        }
    }

    pub fn account_index_mut(&mut self) -> &mut AccountIndexRegistry {
        let base_idx = self.base.account_index();
        self.account_index_override
            .get_or_insert_with(|| base_idx.clone())
    }

    /// Valida una transacción regular contra la vista combinada (`base + deltas`) sin mutar (Shard 0 / Monolithic).
    pub fn validate_transaction_with_batch(
        &self,
        tx: &Transaction,
        current_height: BlockHeight,
        batch_sig_verified: bool,
    ) -> Result<Amount, UtxoError> {
        self.validate_transaction_for_shard(tx, current_height, batch_sig_verified, ShardId::BEACON)
    }

    /// Valida una transacción regular contra el overlay vinculada al dominio criptográfico de `shard_id`.
    pub fn validate_transaction_for_shard(
        &self,
        tx: &Transaction,
        current_height: BlockHeight,
        batch_sig_verified: bool,
        shard_id: ShardId,
    ) -> Result<Amount, UtxoError> {
        if tx.is_coinbase() {
            return Err(UtxoError::InvalidBlockCoinbaseRule);
        }
        // M-03: Rechazar transacciones confidenciales en shards secundarios
        if !shard_id.is_beacon()
            && (tx.is_confidential()
                || tx.inputs.iter().any(|i| i.is_confidential())
                || tx.outputs.iter().any(|o| o.is_confidential()))
        {
            return Err(UtxoError::ConfidentialVerificationFailed(format!(
                "Transacciones confidenciales solo permitidas en Shard 0 (recibida en {shard_id})"
            )));
        }
        if tx.inputs.is_empty() || tx.outputs.is_empty() {
            return Err(UtxoError::InvalidFeeCalculation);
        }
        for (idx, out) in tx.outputs.iter().enumerate() {
            if !out.is_valid_amount_with_batched_proof(tx.excess_signature.is_some()) {
                return Err(UtxoError::ConfidentialVerificationFailed(format!(
                    "Salida #{idx} viola las invariantes estructurales de monto o confidencialidad"
                )));
            }
        }
        if tx.lock_time > current_height {
            return Err(UtxoError::TransactionLocked {
                lock_time: tx.lock_time.as_u64(),
                current_height: current_height.as_u64(),
            });
        }

        let mut seen_inputs = HashSet::new();
        let mut seen_nullifiers = HashSet::new();
        let mut seen_leaf_indices = HashSet::new();
        for input in &tx.inputs {
            if input.is_confidential() {
                let nullifier = input.nullifier.as_ref().ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed(
                        "Entrada confidencial carece de Nullifier".into(),
                    )
                })?;
                if !seen_nullifiers.insert(*nullifier) {
                    return Err(UtxoError::NullifierAlreadySpent(*nullifier));
                }
                if self.is_nullifier_spent(nullifier) {
                    return Err(UtxoError::NullifierAlreadySpent(*nullifier));
                }
                let branch = input.merkle_branch.as_ref().ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed(
                        "Entrada confidencial carece de MerkleBranch".into(),
                    )
                })?;
                if !seen_leaf_indices.insert(branch.leaf_index) || self.is_leaf_spent(branch.leaf_index) {
                    return Err(UtxoError::ConfidentialVerificationFailed(format!(
                        "Doble gasto de la hoja #{}",
                        branch.leaf_index
                    )));
                }
            } else {
                if input.merkle_branch.is_some()
                    || input.anchor_root.is_some()
                    || input.stealth_opening.is_some()
                {
                    return Err(UtxoError::ConfidentialVerificationFailed(
                        "Entrada transparente con merkle_branch/anchor_root/stealth_opening rechazada"
                            .into(),
                    ));
                }
                if !seen_inputs.insert(input.previous_outpoint) {
                    return Err(UtxoError::DoubleSpendAttempt(input.previous_outpoint));
                }
            }
        }

        let mut total_inputs = Amount::ZERO;
        let mut any_input_confidential = false;

        if !tx.is_confidential() && !tx.inputs.iter().any(|i| i.is_confidential()) {
            let mut pre_in = Amount::ZERO;
            let mut any_utxo_conf = false;
            for input in &tx.inputs {
                let utxo = self
                    .get(&input.previous_outpoint)
                    .ok_or(UtxoError::UtxoNotFound(input.previous_outpoint))?;
                if utxo.output.is_confidential() {
                    any_utxo_conf = true;
                } else {
                    pre_in = pre_in
                        .checked_add(utxo.output.amount)
                        .map_err(|_| UtxoError::InvalidFeeCalculation)?;
                }
            }
            if !any_utxo_conf {
                let total_out_all = tx
                    .total_output_amount()
                    .map_err(|_| UtxoError::InvalidFeeCalculation)?;
                if pre_in < total_out_all {
                    return Err(UtxoError::InsufficientFunds {
                        total_inputs: pre_in.as_atomic(),
                        total_outputs: total_out_all.as_atomic(),
                    });
                }
            }
        }

        // Si hay entradas confidenciales y el overlay añadió hojas nuevas, construir vista temporal del árbol
        let mut temp_tree_opt = None;
        for (idx, input) in tx.inputs.iter().enumerate() {
            if input.is_confidential() {
                any_input_confidential = true;
                let branch = input.merkle_branch.as_ref().ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed(
                        "Entrada confidencial carece de MerkleBranch".into(),
                    )
                })?;
                let leaf_owner = self.get_leaf_owner(branch.leaf_index).ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed(format!(
                        "Hoja #{} carece de propietario registrado en el acumulador",
                        branch.leaf_index
                    ))
                })?;
                let tree_ref = if self.added_leaves.is_empty() {
                    self.base.commitment_tree()
                } else {
                    temp_tree_opt.get_or_insert_with(|| {
                        let mut t = self.base.commitment_tree().clone();
                        for (c, _, _) in &self.added_leaves {
                            let _ = t.append(*c);
                        }
                        t
                    })
                };
                TxVerifier::verify_pqc_confidential_input(
                    tx,
                    idx,
                    input,
                    tree_ref,
                    self.base.nullifier_set(),
                    self.base.spent_leaf_indices(),
                    leaf_owner,
                )?;
            } else {
                let utxo = self
                    .get(&input.previous_outpoint)
                    .ok_or(UtxoError::UtxoNotFound(input.previous_outpoint))?;
                if utxo.output.is_pqc_confidential() || utxo.output.pqc_commitment.is_some() {
                    return Err(UtxoError::ConfidentialVerificationFailed(
                        "Una salida confidencial PQC solo puede gastarse con nullifier y prueba Merkle en el acumulador"
                            .into(),
                    ));
                }
                if utxo.output.is_confidential() {
                    any_input_confidential = true;
                }
                TxVerifier::verify_input_authorization_for_shard(
                    tx,
                    idx,
                    input,
                    utxo,
                    current_height,
                    batch_sig_verified,
                    shard_id,
                )?;
                total_inputs = total_inputs
                    .checked_add(utxo.output.amount)
                    .map_err(|_| UtxoError::InvalidFeeCalculation)?;
            }
        }

        let is_confidential = tx.is_confidential() || any_input_confidential;
        if is_confidential {
            let mut range_batch = Vec::new();
            for (idx, out) in tx.outputs.iter().enumerate() {
                if out.is_confidential() {
                    let comm = out.commitment.as_ref().ok_or_else(|| {
                        UtxoError::ConfidentialVerificationFailed(format!(
                            "Salida confidencial #{idx} carece de compromiso Pedersen vinculante"
                        ))
                    })?;
                    if let Some(proof) = out.range_proof.as_ref() {
                        range_batch.push((proof, comm));
                    }
                    if out.is_pqc_confidential() && out.encrypted_payload.is_none() {
                        return Err(UtxoError::ConfidentialVerificationFailed(format!(
                            "Salida PQC confidencial #{idx} carece de payload cifrado"
                        )));
                    }
                }
            }
            if !range_batch.is_empty() {
                RangeProof::batch_verify_with_bits(
                    &range_batch,
                    rots_crypto_zk::EXTENDED_RANGE_BITS,
                )
                .map_err(|e| {
                    UtxoError::ConfidentialVerificationFailed(format!(
                        "Verificación por lotes de Range Proofs (128-bit) falló: {e}"
                    ))
                })?;
            }
            let excess_sig = tx.excess_signature.as_ref().ok_or_else(|| {
                UtxoError::ConfidentialVerificationFailed(
                    "Transacción confidencial requiere excess_signature".into(),
                )
            })?;
            let mut input_commitments = Vec::with_capacity(tx.inputs.len());
            for (idx, input) in tx.inputs.iter().enumerate() {
                if input.is_confidential() {
                    let branch = input.merkle_branch.as_ref().ok_or_else(|| {
                        UtxoError::ConfidentialVerificationFailed(format!(
                            "Entrada confidencial #{idx} carece de MerkleBranch"
                        ))
                    })?;
                    let in_comm =
                        self.get_pedersen_commitment_for_leaf(branch.leaf_index).ok_or_else(|| {
                            UtxoError::ConfidentialVerificationFailed(format!(
                                "No se encontró compromiso homomórfico para hoja #{}",
                                branch.leaf_index
                            ))
                        })?;
                    input_commitments.push(in_comm);
                } else if let Some(utxo) = self.get(&input.previous_outpoint) {
                    if let Some(ref comm) = utxo.output.commitment {
                        input_commitments.push(*comm);
                    } else {
                        input_commitments.push(PedersenCommitment::commit_public(
                            utxo.output.amount.as_allianz(),
                        ));
                    }
                } else {
                    return Err(UtxoError::UtxoNotFound(input.previous_outpoint));
                }
            }
            let mut output_commitments = Vec::new();
            let mut explicit_fee = Amount::ZERO;
            for out in &tx.outputs {
                if out.recipient_pubkey_hash.is_zero() && !out.is_confidential() {
                    explicit_fee = explicit_fee
                        .checked_add(out.amount)
                        .map_err(|_| UtxoError::InvalidFeeCalculation)?;
                } else if let Some(ref comm) = out.commitment {
                    output_commitments.push(*comm);
                } else {
                    output_commitments.push(PedersenCommitment::commit_public(
                        out.amount.as_allianz(),
                    ));
                }
            }
            let sighash = tx.sighash_for_shard(0, shard_id.as_u16()).map_err(|e| {
                UtxoError::SignatureVerificationFailed(format!("Error sighash ZK: {e}"))
            })?;
            rots_crypto_zk::verify_transaction_balance(
                &input_commitments,
                &output_commitments,
                explicit_fee.as_allianz(),
                excess_sig,
                sighash.as_bytes(),
            )
            .map_err(|e| {
                UtxoError::ConfidentialVerificationFailed(format!(
                    "Conservación de balance ZK fallida: {e}"
                ))
            })?;
            if !any_input_confidential && total_inputs < explicit_fee {
                return Err(UtxoError::InsufficientFunds {
                    total_inputs: total_inputs.as_atomic(),
                    total_outputs: explicit_fee.as_atomic(),
                });
            }
            return Ok(explicit_fee);
        }

        let total_outputs_all = tx
            .total_output_amount()
            .map_err(|_| UtxoError::InvalidFeeCalculation)?;
        if total_inputs < total_outputs_all {
            return Err(UtxoError::InsufficientFunds {
                total_inputs: total_inputs.as_atomic(),
                total_outputs: total_outputs_all.as_atomic(),
            });
        }
        let mut spendable_outputs = Amount::ZERO;
        for out in &tx.outputs {
            if !out.recipient_pubkey_hash.is_zero() {
                spendable_outputs = spendable_outputs
                    .checked_add(out.amount)
                    .map_err(|_| UtxoError::InvalidFeeCalculation)?;
            }
        }
        total_inputs
            .checked_sub(spendable_outputs)
            .map_err(|_| UtxoError::InvalidFeeCalculation)
    }

    /// Aplica una transacción regular sobre el overlay sin clonar `base`.
    pub fn apply_transaction(
        &mut self,
        tx: &Transaction,
        current_height: BlockHeight,
    ) -> Result<Amount, UtxoError> {
        self.apply_transaction_with_batch(tx, current_height, false)
    }

    /// Aplica una transacción regular sobre el overlay con soporte de `BatchSignatureProof`.
    pub fn apply_transaction_with_batch(
        &mut self,
        tx: &Transaction,
        current_height: BlockHeight,
        batch_sig_verified: bool,
    ) -> Result<Amount, UtxoError> {
        let fee = self.validate_transaction_with_batch(tx, current_height, batch_sig_verified)?;

        let new_pqc_count = tx
            .outputs
            .iter()
            .filter(|o| {
                !(o.recipient_pubkey_hash.is_zero() && !o.is_confidential())
                    && o.pqc_commitment.is_some()
            })
            .count() as u64;
        let max_leaves = 1u64 << rots_crypto_zk::ACCUMULATOR_TREE_DEPTH;
        let current_leaves = self
            .base
            .commitment_tree()
            .len()
            .saturating_add(self.added_leaves.len() as u64);
        if current_leaves.saturating_add(new_pqc_count) > max_leaves {
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Capacidad máxima del árbol acumulador alcanzada".into(),
            ));
        }

        for input in &tx.inputs {
            if input.is_confidential() {
                if let Some(ref nullifier) = input.nullifier {
                    self.mark_nullifier_spent(*nullifier);
                }
                if let Some(ref branch) = input.merkle_branch {
                    self.mark_leaf_spent(branch.leaf_index);
                }
            } else {
                self.remove(&input.previous_outpoint);
            }
        }

        let tx_id = tx.tx_id();
        for (index, output) in tx.outputs.iter().enumerate() {
            if output.recipient_pubkey_hash.is_zero() && !output.is_confidential() {
                continue;
            }
            if output.is_pqc_confidential() {
                let pqc_comm = output.pqc_commitment.ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed(
                        "Salida PQC confidencial carece de pqc_commitment".into(),
                    )
                })?;
                let pedersen = output
                    .commitment
                    .unwrap_or_else(|| PedersenCommitment::commit_public(output.amount.as_atomic()));
                self.push_leaf(pqc_comm, pedersen, output.recipient_pubkey_hash);
            } else {
                let outpoint = OutPoint::new(tx_id, index as u32);
                let entry = UtxoEntry::new_regular(output.clone(), current_height);
                self.insert(outpoint, entry);
            }
        }

        Ok(fee)
    }

    /// Inserta las salidas de Coinbase en el overlay.
    pub fn apply_coinbase(&mut self, coinbase_tx: &Transaction, height: BlockHeight) {
        let tx_id = coinbase_tx.tx_id();
        for (index, output) in coinbase_tx.outputs.iter().enumerate() {
            // AUD9-B04: Alinear con modo Sharded omitiendo salidas coinbase de monto 0 o dirección nula.
            if output.amount.is_zero() || output.recipient_pubkey_hash.is_zero() {
                continue;
            }
            let outpoint = OutPoint::new(tx_id, index as u32);
            let entry = UtxoEntry::new_coinbase(output.clone(), height);
            self.insert(outpoint, entry);
        }
    }

    /// Actualiza `AccountIndexRegistry` dentro del overlay para un bloque aplicado.
    pub fn update_account_index_for_block(
        &mut self,
        coinbase_tx: &Transaction,
        transactions: &[Transaction],
        height: BlockHeight,
    ) {
        let h_u32 = height.as_u64() as u32;
        let idx = self.account_index_mut();

        let cb_id = coinbase_tx.tx_id();
        for (out_idx, out) in coinbase_tx.outputs.iter().enumerate() {
            if !out.amount.is_zero() && !out.recipient_pubkey_hash.is_zero() {
                idx.register_address(out.recipient_pubkey_hash);
                if out_idx <= u8::MAX as usize {
                    idx.register_utxo(
                        CompactInputRef::new(h_u32, 0, out_idx as u8),
                        OutPoint::new(cb_id, out_idx as u32),
                    );
                }
            }
        }

        for (pos_i, tx) in transactions.iter().enumerate() {
            let tx_idx = pos_i + 1;
            for input in &tx.inputs {
                if !input.is_confidential() {
                    if is_xmss_public_key(&input.public_key) {
                        let _ = idx.register_xmss_pubkey(&input.public_key);
                    }
                    idx.remove_utxo(&input.previous_outpoint);
                }
            }
            let tx_id = tx.tx_id();
            for (out_idx, out) in tx.outputs.iter().enumerate() {
                if !out.recipient_pubkey_hash.is_zero() && !out.is_pqc_confidential() {
                    idx.register_address(out.recipient_pubkey_hash);
                    if tx_idx <= u16::MAX as usize && out_idx <= u8::MAX as usize {
                        idx.register_utxo(
                            CompactInputRef::new(h_u32, tx_idx as u16, out_idx as u8),
                            OutPoint::new(tx_id, out_idx as u32),
                        );
                    }
                }
            }
        }
    }

    /// Valida y aplica un bloque completo sobre el overlay (equivalente a `BlockApplicator::apply_block_full`).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_block_full(
        &mut self,
        coinbase_tx: &Transaction,
        transactions: &[Transaction],
        height: BlockHeight,
        total_blocks: BlockHeight,
        recycled_portion: Amount,
        batch_sig_proof: Option<&BatchSignatureProof>,
    ) -> Result<Amount, UtxoError> {
        let mut batch_items: Vec<BatchSigPublicItem> = Vec::new();
        for tx in transactions {
            if tx.is_coinbase() {
                continue;
            }
            for (in_idx, input) in tx.inputs.iter().enumerate() {
                if !input.is_confidential() && is_xmss_public_key(&input.public_key) {
                    if let Some((leaf_index, msg_nonce)) =
                        decode_xmss_aggregated_marker(&input.signature)
                    {
                        let pk = XmssPublicKey::from_bytes(&input.public_key)
                            .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))?;
                        let sighash = tx.sighash(in_idx).map_err(|e| {
                            UtxoError::SignatureVerificationFailed(format!("Error de sighash: {e}"))
                        })?;
                        let mut msg_hash = [0u8; 32];
                        msg_hash.copy_from_slice(&sighash.as_bytes()[..32]);
                        batch_items.push(BatchSigPublicItem {
                            public_key: pk,
                            leaf_index,
                            msg_nonce,
                            message_hash: msg_hash,
                        });
                    }
                }
            }
        }

        let batch_sig_verified = if !batch_items.is_empty() {
            let proof = batch_sig_proof.ok_or_else(|| {
                UtxoError::SignatureVerificationFailed(
                    "Bloque contiene firmas XMSS agregadas sin BatchSignatureProof".into(),
                )
            })?;
            BatchSigAir::verify(batch_items, proof)
                .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))?;
            true
        } else {
            if batch_sig_proof.is_some() {
                return Err(UtxoError::SignatureVerificationFailed(
                    "Bloque adjunta BatchSignatureProof pero no contiene entradas XMSS agregadas"
                        .into(),
                ));
            }
            false
        };

        if !coinbase_tx.is_coinbase() || coinbase_tx.lock_time != height {
            return Err(UtxoError::InvalidBlockCoinbaseRule);
        }
        let coinbase_has_forbidden_fields = coinbase_tx.is_confidential()
            || coinbase_tx.outputs.iter().any(|o| {
                o.is_confidential()
                    || o.pqc_commitment.is_some()
                    || o.kem_ciphertext.is_some()
                    || o.encrypted_payload.is_some()
                    || o.commitment.is_some()
                    || o.range_proof.is_some()
            });
        if coinbase_has_forbidden_fields {
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Coinbase no puede ser confidencial ni portar campos PQC/ZK".into(),
            ));
        }

        let mut total_fees = Amount::ZERO;
        for tx in transactions {
            if tx.is_coinbase() {
                return Err(UtxoError::InvalidBlockCoinbaseRule);
            }
            let fee = self.apply_transaction_with_batch(tx, height, batch_sig_verified)?;
            total_fees = total_fees
                .checked_add(fee)
                .map_err(|_| UtxoError::InvalidFeeCalculation)?;
        }

        let subsidy =
            BlockRewardCalculator::block_reward_with_recycling(height, total_blocks, recycled_portion)
                .map_err(|e| UtxoError::MonetaryError(e.to_string()))?;
        let allowed_coinbase = subsidy
            .checked_add(total_fees)
            .map_err(|_| UtxoError::InvalidFeeCalculation)?;
        let claimed_coinbase = coinbase_tx
            .total_output_amount()
            .map_err(|_| UtxoError::InvalidFeeCalculation)?;
        if claimed_coinbase > allowed_coinbase {
            return Err(UtxoError::InvalidCoinbaseSubsidy {
                claimed: claimed_coinbase.as_atomic(),
                allowed: allowed_coinbase.as_atomic(),
            });
        }

        self.apply_coinbase(coinbase_tx, height);
        self.update_account_index_for_block(coinbase_tx, transactions, height);
        Ok(total_fees)
    }

    /// Acredita atómicamente un `CrossShardReceipt` entrante sobre el overlay (equivalente a `UtxoSet::apply_incoming_receipt`).
    pub fn apply_incoming_receipt(
        &mut self,
        receipt: &CrossShardReceipt,
        expected_shard: ShardId,
        active_shards: u16,
        height: BlockHeight,
    ) -> Result<OutPoint, UtxoError> {
        if receipt.is_unbond_request && receipt.is_coinbase {
            return Err(UtxoError::SignatureVerificationFailed(
                "CrossShardReceipt no puede ser simultáneamente coinbase y solicitud de unbonding".into(),
            ));
        }
        if receipt.is_unbond_request {
            if receipt.recipient.is_zero() {
                return Err(UtxoError::InvalidFeeCalculation);
            }
            if !expected_shard.is_beacon() || !receipt.dest_shard.is_beacon() {
                return Err(UtxoError::SignatureVerificationFailed(format!(
                    "CrossShardReceipt de unbonding solo se procesa en Shard 0 (expected={}, dest={})",
                    expected_shard, receipt.dest_shard
                )));
            }
            let rid = receipt.receipt_id();
            let outpoint = OutPoint::new(rid, receipt.output_index);
            if self.is_receipt_consumed(&rid) {
                return Err(UtxoError::DoubleSpendAttempt(outpoint));
            }
            // Solo anti-replay: no acredita saldo UTXO en el overlay.
            self.mark_receipt_consumed(rid);
            return Ok(outpoint);
        }
        if receipt.amount.is_zero() || receipt.recipient.is_zero() {
            return Err(UtxoError::InvalidFeeCalculation);
        }
        // Equivalente exacto a UtxoSet::apply_incoming_receipt (AUD4-C03)
        let actual_recipient_shard = shard_of_address(&receipt.recipient, active_shards);
        if actual_recipient_shard != expected_shard {
            return Err(UtxoError::SignatureVerificationFailed(format!(
                "CrossShardReceipt con destinatario perteneciente a {} rechazado en {} (active_shards={})",
                actual_recipient_shard, expected_shard, active_shards
            )));
        }
        if receipt.dest_shard.as_u16() >= active_shards {
            return Err(UtxoError::SignatureVerificationFailed(format!(
                "CrossShardReceipt con dest_shard {} fuera de rango para active_shards={}",
                receipt.dest_shard, active_shards
            )));
        }
        let rid = receipt.receipt_id();
        if self.is_receipt_consumed(&rid) {
            return Err(UtxoError::DoubleSpendAttempt(OutPoint::new(
                rid,
                receipt.output_index,
            )));
        }
        self.mark_receipt_consumed(rid);
        let outpoint = OutPoint::new(rid, receipt.output_index);
        // AUD18-M02: exigir COINBASE_MATURITY en el reloj del shard destino sin mezclar alturas de shards independientes.
        let entry = if receipt.is_coinbase {
            let creation_height = height;
            UtxoEntry::new_coinbase(
                TxOutput::new(receipt.amount, receipt.recipient),
                creation_height,
            )
        } else {
            UtxoEntry::new_regular(TxOutput::new(receipt.amount, receipt.recipient), height)
        };
        self.insert(outpoint, entry);
        Ok(outpoint)
    }

    /// Valida que todas las entradas de `tx` pertenezcan a `shard_id` en el overlay.
    fn validate_tx_inputs_for_shard(
        &self,
        tx: &Transaction,
        shard_id: ShardId,
        active_shards: u16,
    ) -> Result<(), UtxoError> {
        if active_shards <= 1 {
            return Ok(());
        }
        if (tx.is_confidential()
            || tx.inputs.iter().any(|i| i.is_confidential())
            || tx.outputs.iter().any(|o| o.is_confidential()))
            && !shard_id.is_beacon()
        {
            return Err(UtxoError::ConfidentialVerificationFailed(format!(
                "Transacciones confidenciales solo están permitidas en Shard 0 (recibida en {})",
                shard_id
            )));
        }
        for input in &tx.inputs {
            if input.is_confidential() {
                continue;
            }
            let utxo = self
                .get(&input.previous_outpoint)
                .ok_or(UtxoError::UtxoNotFound(input.previous_outpoint))?;
            // R2-C04: Toda salida confidencial clásica (Pedersen) reside en Shard 0
            if utxo.output.is_confidential() && shard_id.is_beacon() {
                continue;
            }
            let owner_shard = shard_of_address(&utxo.output.recipient_pubkey_hash, active_shards);
            if owner_shard != shard_id {
                return Err(UtxoError::SignatureVerificationFailed(format!(
                    "Entrada {:?} pertenece a {} pero se intentó gastar en {}",
                    input.previous_outpoint, owner_shard, shard_id
                )));
            }
        }
        Ok(())
    }

    /// Aplica una transacción regular en modo multi-shard sobre el overlay (equivalente a `UtxoSet::apply_transaction_for_shard`).
    pub fn apply_transaction_for_shard(
        &mut self,
        tx: &Transaction,
        current_height: BlockHeight,
        batch_sig_verified: bool,
        shard_id: ShardId,
        active_shards: u16,
    ) -> Result<(Amount, Vec<CrossShardReceipt>), UtxoError> {
        if active_shards <= 1 {
            let fee = self.apply_transaction_with_batch(tx, current_height, batch_sig_verified)?;
            return Ok((fee, Vec::new()));
        }

        self.validate_tx_inputs_for_shard(tx, shard_id, active_shards)?;
        let fee = self.validate_transaction_for_shard(
            tx,
            current_height,
            batch_sig_verified,
            shard_id,
        )?;

        let new_pqc_count = tx
            .outputs
            .iter()
            .filter(|o| {
                !(o.recipient_pubkey_hash.is_zero() && !o.is_confidential())
                    && o.pqc_commitment.is_some()
            })
            .count() as u64;
        let max_leaves = 1u64 << rots_crypto_zk::ACCUMULATOR_TREE_DEPTH;
        let current_leaves = self
            .base
            .commitment_tree()
            .len()
            .saturating_add(self.added_leaves.len() as u64);
        if current_leaves.saturating_add(new_pqc_count) > max_leaves {
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Capacidad máxima del árbol acumulador alcanzada".into(),
            ));
        }

        for input in &tx.inputs {
            if input.is_confidential() {
                if let Some(ref nullifier) = input.nullifier {
                    self.mark_nullifier_spent(*nullifier);
                }
                if let Some(ref branch) = input.merkle_branch {
                    self.mark_leaf_spent(branch.leaf_index);
                }
            } else {
                self.remove(&input.previous_outpoint);
            }
        }

        let tx_id = tx.tx_id();
        let mut outgoing_receipts = Vec::new();
        for (index, output) in tx.outputs.iter().enumerate() {
            if output.recipient_pubkey_hash.is_zero() && !output.is_confidential() {
                continue;
            }
            if output.is_pqc_confidential() {
                let pqc_comm = output.pqc_commitment.ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed(
                        "Salida PQC confidencial carece de pqc_commitment".into(),
                    )
                })?;
                let pedersen = output
                    .commitment
                    .unwrap_or_else(|| PedersenCommitment::commit_public(output.amount.as_atomic()));
                self.push_leaf(pqc_comm, pedersen, output.recipient_pubkey_hash);
            } else if output.is_confidential() {
                // C-07: Salidas confidenciales clásicas (Pedersen) permanecen siempre en Shard 0
                let outpoint = OutPoint::new(tx_id, index as u32);
                let entry = UtxoEntry::new_regular(output.clone(), current_height);
                self.insert(outpoint, entry);
            } else {
                let dest_shard = shard_of_address(&output.recipient_pubkey_hash, active_shards);
                if dest_shard == shard_id {
                    let outpoint = OutPoint::new(tx_id, index as u32);
                    let entry = UtxoEntry::new_regular(output.clone(), current_height);
                    self.insert(outpoint, entry);
                } else if !output.amount.is_zero() {
                    outgoing_receipts.push(CrossShardReceipt {
                        source_shard: shard_id,
                        dest_shard,
                        source_height: current_height,
                        source_tx_id: tx_id,
                        output_index: index as u32,
                        recipient: output.recipient_pubkey_hash,
                        amount: output.amount,
                        is_coinbase: false,
                        is_unbond_request: false,
                    });
                }
            }
        }

        Ok((fee, outgoing_receipts))
    }

    /// Actualiza `AccountIndexRegistry` en el overlay para un bloque de shard usando `CompactInputRef::new_in_shard`.
    pub fn update_account_index_for_shard_block(
        &mut self,
        coinbase_tx: &Transaction,
        transactions: &[Transaction],
        incoming_receipts: &[ProvenCrossShardReceipt],
        height: BlockHeight,
        shard_id: ShardId,
        active_shards: u16,
    ) {
        let h_u32 = height.as_u64() as u32;
        let sid_u8 = shard_id.as_u16() as u8;
        let idx = self.account_index_mut();

        let cb_id = coinbase_tx.tx_id();
        for (out_idx, out) in coinbase_tx.outputs.iter().enumerate() {
            if !out.recipient_pubkey_hash.is_zero()
                && !out.amount.is_zero()
                && shard_of_address(&out.recipient_pubkey_hash, active_shards) == shard_id
            {
                idx.register_address(out.recipient_pubkey_hash);
                if out_idx <= u8::MAX as usize {
                    idx.register_utxo(
                        CompactInputRef::new_in_shard(sid_u8, h_u32, 0, out_idx as u8),
                        OutPoint::new(cb_id, out_idx as u32),
                    );
                }
            }
        }

        for (pos_i, tx) in transactions.iter().enumerate() {
            let tx_idx = pos_i + 1;
            for input in &tx.inputs {
                if !input.is_confidential() {
                    if is_xmss_public_key(&input.public_key) {
                        let _ = idx.register_xmss_pubkey(&input.public_key);
                    }
                    idx.remove_utxo(&input.previous_outpoint);
                }
            }
            let tx_id = tx.tx_id();
            for (out_idx, out) in tx.outputs.iter().enumerate() {
                if !out.recipient_pubkey_hash.is_zero()
                    && !out.is_pqc_confidential()
                    && shard_of_address(&out.recipient_pubkey_hash, active_shards) == shard_id
                {
                    idx.register_address(out.recipient_pubkey_hash);
                    if tx_idx < crate::block_applicator::INCOMING_RECEIPT_TX_IDX as usize
                        && out_idx <= u8::MAX as usize
                    {
                        idx.register_utxo(
                            CompactInputRef::new_in_shard(sid_u8, h_u32, tx_idx as u16, out_idx as u8),
                            OutPoint::new(tx_id, out_idx as u32),
                        );
                    }
                }
            }
        }

        for (rc_idx, proven) in incoming_receipts.iter().enumerate() {
            if !proven.receipt.recipient.is_zero() {
                idx.register_address(proven.receipt.recipient);
                if !proven.receipt.is_unbond_request && rc_idx <= u8::MAX as usize {
                    let rid = proven.receipt.receipt_id();
                    idx.register_utxo(
                        CompactInputRef::new_in_shard(
                            sid_u8,
                            h_u32,
                            crate::block_applicator::INCOMING_RECEIPT_TX_IDX,
                            rc_idx as u8,
                        ),
                        OutPoint::new(rid, proven.receipt.output_index),
                    );
                }
            }
        }
    }

    /// Valida y aplica un bloque multi-shard sobre el overlay (equivalente bit-a-bit a `BlockApplicator::apply_block_for_shard`).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_block_for_shard(
        &mut self,
        coinbase_tx: &Transaction,
        transactions: &[Transaction],
        incoming_receipts: &[ProvenCrossShardReceipt],
        height: BlockHeight,
        total_blocks: BlockHeight,
        recycled_portion: Amount,
        batch_sig_proof: Option<&BatchSignatureProof>,
        shard_id: ShardId,
        active_shards: u16,
        anchored_roots: &HashMap<(ShardId, BlockHeight), Hash512>,
    ) -> Result<(Amount, Vec<CrossShardReceipt>), UtxoError> {
        // B-02: Validar parámetros de shard estrictos
        if active_shards == 0 || !active_shards.is_power_of_two() || shard_id.as_u16() >= active_shards {
            return Err(UtxoError::MonetaryError(format!(
                "Parámetros de shard inválidos: shard_id={}, active_shards={active_shards}",
                shard_id.as_u16()
            )));
        }
        if active_shards == 1 && incoming_receipts.is_empty() {
            let fees = self.apply_block_full(
                coinbase_tx,
                transactions,
                height,
                total_blocks,
                recycled_portion,
                batch_sig_proof,
            )?;
            return Ok((fees, Vec::new()));
        }

        let mut batch_items: Vec<BatchSigPublicItem> = Vec::new();
        for tx in transactions {
            if tx.is_coinbase() {
                continue;
            }
            for (in_idx, input) in tx.inputs.iter().enumerate() {
                if !input.is_confidential() && is_xmss_public_key(&input.public_key) {
                    if let Some((leaf_index, msg_nonce)) =
                        decode_xmss_aggregated_marker(&input.signature)
                    {
                        let pk = XmssPublicKey::from_bytes(&input.public_key)
                            .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))?;
                        let sighash = tx
                            .sighash_for_shard(in_idx, shard_id.as_u16())
                            .map_err(|e| {
                                UtxoError::SignatureVerificationFailed(format!("Error de sighash: {e}"))
                            })?;
                        let mut msg_hash = [0u8; 32];
                        msg_hash.copy_from_slice(&sighash.as_bytes()[..32]);
                        batch_items.push(BatchSigPublicItem {
                            public_key: pk,
                            leaf_index,
                            msg_nonce,
                            message_hash: msg_hash,
                        });
                    }
                }
            }
        }

        let batch_sig_verified = if !batch_items.is_empty() {
            let proof = batch_sig_proof.ok_or_else(|| {
                UtxoError::SignatureVerificationFailed(
                    "Bloque contiene firmas XMSS agregadas sin BatchSignatureProof".into(),
                )
            })?;
            BatchSigAir::verify(batch_items, proof)
                .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))?;
            true
        } else {
            if batch_sig_proof.is_some() {
                return Err(UtxoError::SignatureVerificationFailed(
                    "Bloque adjunta BatchSignatureProof pero no contiene entradas XMSS agregadas"
                        .into(),
                ));
            }
            false
        };

        for proven in incoming_receipts {
            let receipt = &proven.receipt;
            let expected_root = anchored_roots
                .get(&(receipt.source_shard, receipt.source_height))
                .ok_or_else(|| {
                    UtxoError::SignatureVerificationFailed(format!(
                        "CrossShardReceipt de ({}, h={}) sin outgoing_receipts_root anclado",
                        receipt.source_shard, receipt.source_height
                    ))
                })?;
            if !proven.verify_against_root(expected_root) {
                return Err(UtxoError::SignatureVerificationFailed(format!(
                    "MerkleProof inválida para CrossShardReceipt de ({}, h={})",
                    receipt.source_shard, receipt.source_height
                )));
            }
            self.apply_incoming_receipt(receipt, shard_id, active_shards, height)?;
        }

        if !coinbase_tx.is_coinbase() || coinbase_tx.lock_time != height {
            return Err(UtxoError::InvalidBlockCoinbaseRule);
        }
        let coinbase_has_forbidden_fields = coinbase_tx.is_confidential()
            || coinbase_tx.outputs.iter().any(|o| {
                o.is_confidential()
                    || o.pqc_commitment.is_some()
                    || o.kem_ciphertext.is_some()
                    || o.encrypted_payload.is_some()
                    || o.commitment.is_some()
                    || o.range_proof.is_some()
            });
        if coinbase_has_forbidden_fields {
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Coinbase no puede ser confidencial ni portar campos PQC/ZK".into(),
            ));
        }

        let mut total_fees = Amount::ZERO;
        let mut outgoing_receipts = Vec::new();
        for tx in transactions {
            if tx.is_coinbase() {
                return Err(UtxoError::InvalidBlockCoinbaseRule);
            }
            let (fee, mut tx_receipts) =
                self.apply_transaction_for_shard(tx, height, batch_sig_verified, shard_id, active_shards)?;
            outgoing_receipts.append(&mut tx_receipts);
            total_fees = total_fees
                .checked_add(fee)
                .map_err(|_| UtxoError::InvalidFeeCalculation)?;
        }

        let subsidy = if shard_id.is_beacon() {
            BlockRewardCalculator::block_reward_with_recycling(height, total_blocks, recycled_portion)
                .map_err(|e| UtxoError::MonetaryError(e.to_string()))?
        } else {
            Amount::ZERO
        };
        let allowed_coinbase = subsidy
            .checked_add(total_fees)
            .map_err(|_| UtxoError::InvalidFeeCalculation)?;
        let claimed_coinbase = coinbase_tx
            .total_output_amount()
            .map_err(|_| UtxoError::InvalidFeeCalculation)?;
        if claimed_coinbase > allowed_coinbase {
            return Err(UtxoError::InvalidCoinbaseSubsidy {
                claimed: claimed_coinbase.as_atomic(),
                allowed: allowed_coinbase.as_atomic(),
            });
        }

        let cb_id = coinbase_tx.tx_id();
        // AUD16-C01: Emitir salidas de Coinbase hacia otro shard como CrossShardReceipt
        // con `is_coinbase: true` para preservar COINBASE_MATURITY en el shard destino.
        for (index, output) in coinbase_tx.outputs.iter().enumerate() {
            if output.amount.is_zero() || output.recipient_pubkey_hash.is_zero() {
                continue;
            }
            let dest = shard_of_address(&output.recipient_pubkey_hash, active_shards);
            if dest != shard_id {
                outgoing_receipts.push(CrossShardReceipt {
                    source_shard: shard_id,
                    dest_shard: dest,
                    source_height: height,
                    source_tx_id: cb_id,
                    output_index: index as u32,
                    recipient: output.recipient_pubkey_hash,
                    amount: output.amount,
                    is_coinbase: true,
                    is_unbond_request: false,
                });
            } else {
                self.insert(
                    OutPoint::new(cb_id, index as u32),
                    UtxoEntry::new_coinbase(output.clone(), height),
                );
            }
        }

        self.update_account_index_for_shard_block(
            coinbase_tx,
            transactions,
            incoming_receipts,
            height,
            shard_id,
            active_shards,
        );
        Ok((total_fees, outgoing_receipts))
    }

    /// Calcula el `state_root()` exacto bit-a-bit equivalente a `UtxoSet::state_root()`
    /// haciendo merge ordenado en streaming de `base.leaf_hash_cache()` + `leaf_hash_deltas`
    /// SIN clonar `UtxoSet`.
    pub fn state_root(&self) -> Hash512 {
        if self.leaf_hash_deltas.is_empty()
            && self.spent_nullifiers.is_empty()
            && self.spent_leaves.is_empty()
            && self.added_leaves.is_empty()
            && self.consumed_receipts_added.is_empty()
            && self.account_index_override.is_none()
        {
            return self.base.state_root();
        }

        // 1. Merge ordenado de hojas UTXO (base + deltas)
        let mut leaf_hashes = Vec::with_capacity(
            self.base
                .leaf_hash_cache()
                .len()
                .saturating_add(self.leaf_hash_deltas.len()),
        );
        let mut base_iter = self.base.leaf_hash_cache().iter().peekable();
        let mut delta_iter = self.leaf_hash_deltas.iter().peekable();

        loop {
            match (base_iter.peek(), delta_iter.peek()) {
                (Some(&(bk, bv)), Some(&(dk, dv))) => match bk.cmp(dk) {
                    std::cmp::Ordering::Less => {
                        leaf_hashes.push(*bv);
                        base_iter.next();
                    }
                    std::cmp::Ordering::Equal => {
                        if let Some(new_hash) = dv {
                            leaf_hashes.push(*new_hash);
                        }
                        base_iter.next();
                        delta_iter.next();
                    }
                    std::cmp::Ordering::Greater => {
                        if let Some(new_hash) = dv {
                            leaf_hashes.push(*new_hash);
                        }
                        delta_iter.next();
                    }
                },
                (Some(&(_, bv)), None) => {
                    leaf_hashes.push(*bv);
                    base_iter.next();
                }
                (None, Some(&(_, dv))) => {
                    if let Some(new_hash) = dv {
                        leaf_hashes.push(*new_hash);
                    }
                    delta_iter.next();
                }
                (None, None) => break,
            }
        }

        let utxo_root = if leaf_hashes.is_empty() {
            Hash512::ZERO
        } else {
            MerkleTree512::from_leaves(&leaf_hashes)
                .map(|t| t.root())
                .unwrap_or(Hash512::ZERO)
        };

        // 2. Estado confidencial (NullifierSet + CommitmentTree + aux)
        let has_conf = !self.base.nullifier_set().is_empty()
            || !self.spent_nullifiers.is_empty()
            || !self.base.commitment_tree().is_empty()
            || !self.added_leaves.is_empty()
            || !self.base.leaf_commitments().is_empty()
            || !self.base.leaf_owners().is_empty()
            || !self.base.spent_leaf_indices().is_empty()
            || !self.spent_leaves.is_empty();

        let base_root = if !has_conf {
            utxo_root
        } else {
            let nullifier_root = if self.spent_nullifiers.is_empty() {
                self.base.nullifier_set().compute_root()
            } else {
                let mut ns = self.base.nullifier_set().clone();
                for n in &self.spent_nullifiers {
                    let _ = ns.mark_spent(*n);
                }
                ns.compute_root()
            };
            let commitment_root = if self.added_leaves.is_empty() {
                self.base.commitment_tree().root()
            } else {
                let mut ct = self.base.commitment_tree().clone();
                for (c, _, _) in &self.added_leaves {
                    let _ = ct.append(*c);
                }
                ct.root()
            };

            let total_comms = self.base.leaf_commitments().len() + self.added_leaves.len();
            let total_owners = self.base.leaf_owners().len() + self.added_leaves.len();
            let mut merged_spent: HashSet<u64> = self.base.spent_leaf_indices().clone();
            merged_spent.extend(self.spent_leaves.iter().copied());
            let mut sorted_spent: Vec<u64> = merged_spent.into_iter().collect();
            sorted_spent.sort_unstable();

            let mut aux_buf =
                Vec::with_capacity(12 + total_comms * 64 + total_owners * 64 + sorted_spent.len() * 8);
            aux_buf.extend_from_slice(&(total_comms as u32).to_le_bytes());
            for c in self.base.leaf_commitments() {
                aux_buf.extend_from_slice(&c.to_bytes());
            }
            for (_, c, _) in &self.added_leaves {
                aux_buf.extend_from_slice(&c.to_bytes());
            }
            aux_buf.extend_from_slice(&(total_owners as u32).to_le_bytes());
            for o in self.base.leaf_owners() {
                aux_buf.extend_from_slice(o.as_bytes());
            }
            for (_, _, o) in &self.added_leaves {
                aux_buf.extend_from_slice(o.as_bytes());
            }
            aux_buf.extend_from_slice(&(sorted_spent.len() as u32).to_le_bytes());
            for idx in sorted_spent {
                aux_buf.extend_from_slice(&idx.to_le_bytes());
            }
            let aux_root = hash512_with_domain(b"ROTS-STATE-ACCUMULATOR-AUX-V2", &aux_buf);

            let mut combined = [0u8; 256];
            combined[0..64].copy_from_slice(utxo_root.as_bytes());
            combined[64..128].copy_from_slice(nullifier_root.as_bytes());
            combined[128..192].copy_from_slice(commitment_root.as_bytes());
            combined[192..256].copy_from_slice(aux_root.as_bytes());
            hash512_with_domain(DOMAIN_STATE_COMMITMENT, &combined)
        };

        // 3. AccountIndexRegistry
        let acc_idx = self
            .account_index_override
            .as_ref()
            .unwrap_or_else(|| self.base.account_index());
        let with_index = if acc_idx.is_empty() {
            base_root
        } else {
            let idx_root = acc_idx.compute_root();
            let mut buf = [0u8; 128];
            buf[0..64].copy_from_slice(base_root.as_bytes());
            buf[64..128].copy_from_slice(idx_root.as_bytes());
            hash512_with_domain(DOMAIN_STATE_COMMITMENT, &buf)
        };

        // 4. Consumed receipts cross-shard
        if self.base.consumed_receipts().is_empty() && self.consumed_receipts_added.is_empty() {
            with_index
        } else {
            let mut merged: HashSet<Hash512> = self.base.consumed_receipts().clone();
            merged.extend(self.consumed_receipts_added.iter().copied());
            let mut sorted: Vec<Hash512> = merged.into_iter().collect();
            sorted.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            let mut rc_buf = Vec::with_capacity(4 + sorted.len() * 64);
            rc_buf.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
            for id in sorted {
                rc_buf.extend_from_slice(id.as_bytes());
            }
            let rc_root = hash512_with_domain(DOMAIN_CONSUMED_RECEIPTS_ROOT, &rc_buf);
            let mut buf = [0u8; 128];
            buf[0..64].copy_from_slice(with_index.as_bytes());
            buf[64..128].copy_from_slice(rc_root.as_bytes());
            hash512_with_domain(DOMAIN_CONSUMED_RECEIPTS_ROOT, &buf)
        }
    }

    /// Aplica los cambios acumulados de este overlay directamente sobre un `UtxoSet` mutable de destino.
    pub fn commit_to(self, target: &mut UtxoSet) {
        for (outpoint, entry_opt) in self.deltas {
            if let Some(entry) = entry_opt {
                target.insert(outpoint, entry);
            } else {
                target.remove(&outpoint);
            }
        }
        for nullifier in self.spent_nullifiers {
            let _ = target.nullifier_set_mut().mark_spent(nullifier);
        }
        for leaf_idx in self.spent_leaves {
            target.mark_leaf_spent(leaf_idx);
        }
        for (pqc_comm, pedersen, owner) in self.added_leaves {
            if target.commitment_tree_mut().append(pqc_comm).is_ok() {
                target.append_leaf_commitment_with_owner(pedersen, owner);
            }
        }
        for rid in self.consumed_receipts_added {
            target.mark_receipt_consumed(rid);
        }
        if let Some(idx) = self.account_index_override {
            *target.account_index_mut() = idx;
        }
    }

    /// Convierte el overlay en un `UtxoSet` consolidado (solo si el llamador requiere propiedad).
    pub fn to_utxo_set(&self) -> UtxoSet {
        let mut set = self.base.clone();
        self.clone().commit_to(&mut set);
        set
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rots_tx::{CoinbaseBuilder, TxOutput};

    #[test]
    fn test_utxo_overlay_state_root_exact_equivalence_with_utxo_set() {
        let mut base = UtxoSet::new();
        for i in 0..8u8 {
            let mut tx_raw = [0u8; 64];
            tx_raw[0] = i;
            let mut addr_raw = [0u8; 64];
            addr_raw[0] = i + 1;
            let op = OutPoint::new(Hash512::from_bytes(tx_raw), 0);
            base.insert(
                op,
                UtxoEntry::new_regular(
                    TxOutput::new(Amount::from_atomic(500 * (i as u128 + 1)), Hash512::from_bytes(addr_raw)),
                    BlockHeight::new(1),
                ),
            );
        }

        // Clonar para comparar mutación directa vs UtxoOverlay sin clonar base
        let mut direct = base.clone();
        let mut overlay = UtxoOverlay::new(&base);

        // Remover 2 UTXOs, insertar 2 nuevos, aplicar coinbase y marcar recibo consumido
        let op_rem_0 = OutPoint::new(Hash512::from_bytes([0u8; 64]), 0);
        let mut tx3 = [0u8; 64];
        tx3[0] = 3;
        let op_rem_3 = OutPoint::new(Hash512::from_bytes(tx3), 0);

        direct.remove(&op_rem_0);
        overlay.remove(&op_rem_0);
        direct.remove(&op_rem_3);
        overlay.remove(&op_rem_3);

        let new_op = OutPoint::new(Hash512::from_bytes([0x99; 64]), 1);
        let new_entry = UtxoEntry::new_regular(
            TxOutput::new(Amount::from_atomic(7777), Hash512::from_bytes([0x42; 64])),
            BlockHeight::new(2),
        );
        direct.insert(new_op, new_entry.clone());
        overlay.insert(new_op, new_entry);

        let cb = CoinbaseBuilder::build(
            BlockHeight::new(2),
            Amount::from_atomic(10_000),
            Hash512::from_bytes([0x55; 64]),
            b"test_cb",
        )
        .unwrap();
        direct.apply_coinbase(&cb, BlockHeight::new(2));
        overlay.apply_coinbase(&cb, BlockHeight::new(2));
        crate::BlockApplicator::update_account_index_for_block(&mut direct, &cb, &[], BlockHeight::new(2));
        overlay.update_account_index_for_block(&cb, &[], BlockHeight::new(2));

        let rid = Hash512::from_bytes([0xAB; 64]);
        direct.mark_receipt_consumed(rid);
        overlay.mark_receipt_consumed(rid);

        assert_eq!(overlay.state_root(), direct.state_root());
    }

    #[test]
    fn test_utxo_overlay_apply_block_for_shard_exact_equivalence() {
        use rots_crypto_hash::hash512;
        use rots_crypto_pqc::{MlDsa87KeyPair, PqcSignature};
        use rots_tx::{CoinbaseBuilder, TxInput};

        let active_shards = 2u16;
        let shard_id = ShardId(1);

        // Generar clave en Shard 1 y dirección destino en Shard 0 (recibo saliente)
        let (kp1, addr1) = loop {
            let kp = MlDsa87KeyPair::generate().unwrap();
            let a = hash512(kp.public_key().as_bytes());
            if shard_of_address(&a, active_shards) == ShardId(1) {
                break (kp, a);
            }
        };
        let mut addr0_bytes = [0u8; 64];
        addr0_bytes[0] = 0;
        addr0_bytes[1] = 0xAA;
        let addr0 = Hash512::from_bytes(addr0_bytes);

        let mut base = UtxoSet::new();
        base.account_index_mut().set_origin_shard(1);
        let op1 = OutPoint::new(Hash512::from_bytes([0x21; 64]), 0);
        base.insert(
            op1,
            UtxoEntry::new_regular(TxOutput::new(Amount::from_atomic(50_000), addr1), BlockHeight::new(1)),
        );

        // Recibo entrante hacia Shard 1
        let inc_raw = CrossShardReceipt {
            source_shard: ShardId(0),
            dest_shard: ShardId(1),
            source_height: BlockHeight::new(1),
            source_tx_id: Hash512::from_bytes([0x31; 64]),
            output_index: 0,
            recipient: addr1,
            amount: Amount::from_atomic(12_000),
            is_coinbase: false,
            is_unbond_request: false,
        };
        let (inc_root, inc_proven) =
            CrossShardReceipt::prove_receipts_batch(&[inc_raw]).unwrap();
        let mut anchored = HashMap::new();
        anchored.insert((ShardId(0), BlockHeight::new(1)), inc_root);

        // TX en Shard 1 firmada con sighash_for_shard(0, 1) que emite recibo saliente hacia Shard 0
        let mut tx = Transaction::new(
            1,
            vec![TxInput::new(op1, Vec::new(), kp1.public_key().as_bytes().to_vec())],
            vec![
                TxOutput::new(Amount::from_atomic(20_000), addr0), // saliente a Shard 0
                TxOutput::new(Amount::from_atomic(29_000), addr1), // cambio en Shard 1 (fee = 1_000)
            ],
            BlockHeight::new(2),
        )
        .unwrap();
        let sh = tx.sighash_for_shard(0, 1).unwrap();
        tx.inputs[0].signature = kp1.sign(sh.as_bytes()).unwrap().to_bytes();

        // Coinbase en Shard 1: subsidio 0 + fee 1_000
        let cb = CoinbaseBuilder::build(
            BlockHeight::new(2),
            Amount::from_atomic(1_000),
            addr1,
            b"cb_s1",
        )
        .unwrap();

        let mut direct = base.clone();
        let (fees_direct, out_direct) = crate::BlockApplicator::apply_block_for_shard(
            &mut direct,
            &cb,
            &[tx.clone()],
            &inc_proven,
            BlockHeight::new(2),
            BlockHeight::new(100_000),
            Amount::ZERO,
            None,
            shard_id,
            active_shards,
            &anchored,
        )
        .expect("direct apply_block_for_shard");

        let mut overlay = UtxoOverlay::new(&base);
        let (fees_ov, out_ov) = overlay
            .apply_block_for_shard(
                &cb,
                &[tx],
                &inc_proven,
                BlockHeight::new(2),
                BlockHeight::new(100_000),
                Amount::ZERO,
                None,
                shard_id,
                active_shards,
                &anchored,
            )
            .expect("overlay apply_block_for_shard");

        assert_eq!(fees_direct, fees_ov);
        assert_eq!(out_direct, out_ov);
        assert_eq!(out_direct.len(), 1);
        assert_eq!(overlay.state_root(), direct.state_root());
    }

    #[test]
    fn test_aud7_m01_pqc_confidential_outputs_do_not_pollute_account_index_and_match_state_root() {
        use rots_crypto_hash::hash512;
        use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
        use rots_types::BlockHeight;

        let base = UtxoSet::new();
        let cb_addr = hash512(b"aud7_m01_coinbase");
        let cb = CoinbaseBuilder::build(
            BlockHeight::new(1),
            Amount::from_tokens(1).unwrap(),
            cb_addr,
            b"aud7_m01_cb",
        )
        .expect("coinbase");

        // Crear una transacción con salida confidencial PQC (one_time_key no nula)
        let otk = hash512(b"aud7_m01_stealth_otk");
        let pqc_out = TxOutput::new_pqc_confidential(
            vec![0xAA; 1568],
            hash512(b"aud7_m01_pqc_comm"),
            vec![0xBB; 80],
            otk,
        );
        let pqc_tx = Transaction::new(
            1,
            vec![TxInput::new(OutPoint::new(hash512(b"aud7_m01_in"), 0), vec![], vec![])],
            vec![pqc_out],
            BlockHeight::new(0),
        )
        .unwrap();

        let mut direct = base.clone();
        crate::BlockApplicator::update_account_index_for_block(
            &mut direct,
            &cb,
            &[pqc_tx.clone()],
            BlockHeight::new(1),
        );

        let mut overlay = UtxoOverlay::new(&base);
        overlay.update_account_index_for_block(&cb, &[pqc_tx.clone()], BlockHeight::new(1));

        // La dirección stealth PQC y su outpoint fantasma JAMÁS deben registrarse en AccountIndexRegistry
        assert!(
            !direct.account_index().account_entries().iter().any(|e| e.address == otk),
            "AUD7-M01: salida confidencial PQC no debe crear cuenta permanente en AccountIndexRegistry"
        );
        assert!(
            !direct.account_index().utxo_positions().values().any(|op| *op == OutPoint::new(pqc_tx.tx_id(), 0)),
            "AUD7-M01: salida confidencial PQC no debe crear outpoint fantasma en AccountIndexRegistry"
        );
        assert!(
            direct.account_index().account_entries().iter().any(|e| e.address == cb_addr),
            "La salida transparente de coinbase sí debe indexarse"
        );
        assert_eq!(
            overlay.state_root(),
            direct.state_root(),
            "AUD7-M01: paridad exacta de state_root entre UtxoOverlay y UtxoSet"
        );
    }

    #[test]
    fn test_aud14_b05_overlay_skips_zero_amount_cross_shard_receipt() {
        use rots_crypto_hash::hash512;
        use rots_crypto_pqc::{MlDsa87KeyPair, PqcSignature};
        use rots_tx::TxInput;

        let active_shards: u16 = 2;
        let shard_id = ShardId(1);
        let (kp1, addr1) = loop {
            let kp = MlDsa87KeyPair::generate().unwrap();
            let a = hash512(kp.public_key().as_bytes());
            if shard_of_address(&a, active_shards) == shard_id {
                break (kp, a);
            }
        };
        let mut addr0_bytes = [0u8; 64];
        addr0_bytes[1] = 0xBB;
        let addr0 = loop {
            let candidate = Hash512::from_bytes(addr0_bytes);
            if shard_of_address(&candidate, active_shards) == ShardId(0) {
                break candidate;
            }
            addr0_bytes[0] = addr0_bytes[0].wrapping_add(1);
        };

        let mut base = UtxoSet::new();
        let op1 = OutPoint::new(Hash512::from_bytes([0x41; 64]), 0);
        base.insert(
            op1,
            UtxoEntry::new_regular(TxOutput::new(Amount::from_atomic(10_000), addr1), BlockHeight::new(1)),
        );

        // Construir `Transaction` con monto 1 y mutar a `Amount::ZERO` (igual que `set.rs::test_aud13_m06`)
        // para verificar paridad de defensa en profundidad en `UtxoOverlay::apply_transaction_for_shard`.
        let mut tx = Transaction::new(
            1,
            vec![TxInput::new(op1, Vec::new(), kp1.public_key().as_bytes().to_vec())],
            vec![
                TxOutput::new(Amount::from_atomic(1), addr0),
                TxOutput::new(Amount::from_atomic(9_000), addr1),
            ],
            BlockHeight::new(2),
        )
        .unwrap();
        tx.outputs[0].amount = Amount::ZERO;
        let sh = tx.sighash_for_shard(0, 1).unwrap();
        tx.inputs[0].signature = kp1.sign(sh.as_bytes()).unwrap().to_bytes();

        let mut direct = base.clone();
        let res_direct =
            direct.apply_transaction_for_shard(&tx, BlockHeight::new(2), false, shard_id, active_shards);

        let mut overlay = UtxoOverlay::new(&base);
        let res_ov =
            overlay.apply_transaction_for_shard(&tx, BlockHeight::new(2), false, shard_id, active_shards);

        assert!(res_direct.is_err(), "UtxoSet debe rechazar salida cross-shard de monto cero");
        assert!(res_ov.is_err(), "UtxoOverlay debe rechazar salida cross-shard de monto cero");
        assert!(direct.contains(&op1));
        assert!(overlay.contains(&op1));
        assert_eq!(overlay.state_root(), direct.state_root());
    }
}
