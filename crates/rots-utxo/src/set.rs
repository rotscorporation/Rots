//! Conjunto UTXO en memoria con prevención de doble gasto y cálculo de comisiones.

use std::collections::{BTreeMap, HashMap, HashSet};
use rots_consensus_types::{CrossShardReceipt, ShardId};
use rots_crypto_hash::{hash512_with_domain, Hash512, MerkleTree512, DOMAIN_STATE_COMMITMENT};
use rots_crypto_zk::{CommitmentTree, PedersenCommitment, RangeProof};
use rots_tx::{OutPoint, Transaction, TxOutput};
use rots_types::{Amount, BlockHeight};

use crate::account_index::AccountIndexRegistry;
use crate::entry::UtxoEntry;
use crate::error::UtxoError;
use crate::nullifier_set::NullifierSet;
use crate::shard_partition::{shard_of_address, validate_tx_inputs_for_shard};
use crate::verifier::TxVerifier;

/// Dominio criptográfico para comprometer el conjunto `consumed_receipts` en `state_root()`.
pub const DOMAIN_CONSUMED_RECEIPTS_ROOT: &[u8] = b"ROTS-CONSUMED-RECEIPTS-ROOT-V1";

/// AUD-A04: Datos O(1) de una entrada confidencial extraídos del acumulador para verificación off-lock.
#[derive(Clone, Debug)]
pub struct ConfidentialInputSnapshot {
    pub nullifier_spent: bool,
    pub leaf_spent: bool,
    pub anchor_valid: bool,
    pub leaf_value: Option<Hash512>,
    pub leaf_owner: Option<Hash512>,
    pub pedersen_commitment: Option<PedersenCommitment>,
}

/// AUD-A04: Subconjunto ligero O(|inputs|) de `UtxoSet` para validar transacciones transparentes
/// y confidenciales completamente fuera de lock sin clonar el `UtxoSet` completo.
#[derive(Clone, Debug)]
pub struct TxVerifySnapshot {
    pub transparent_entries: HashMap<OutPoint, UtxoEntry>,
    pub confidential_inputs: HashMap<usize, ConfidentialInputSnapshot>,
}

/// Estado del libro mayor basado en el conjunto no gastado (UTXO set),
/// con soporte integrado para registro de Nullifiers, índice por dirección O(1),
/// registro determinista de cuentas/UTXOs (`AccountIndexRegistry`) y caché incremental de hojas.
#[derive(Clone, Debug, Default)]
pub struct UtxoSet {
    entries: HashMap<OutPoint, UtxoEntry>,
    address_index: HashMap<Hash512, HashSet<OutPoint>>,
    leaf_hash_cache: BTreeMap<([u8; 64], u32), Hash512>,
    nullifier_set: NullifierSet,
    commitment_tree: CommitmentTree,
    leaf_commitments: Vec<PedersenCommitment>,
    leaf_owners: Vec<Hash512>,
    spent_leaf_indices: HashSet<u64>,
    account_index: AccountIndexRegistry,
    consumed_receipts: HashSet<Hash512>,
}

impl PartialEq for UtxoSet {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
            && self.nullifier_set == other.nullifier_set
            && self.commitment_tree == other.commitment_tree
            && self.leaf_commitments == other.leaf_commitments
            && self.leaf_owners == other.leaf_owners
            && self.spent_leaf_indices == other.spent_leaf_indices
            && self.account_index == other.account_index
            && self.consumed_receipts == other.consumed_receipts
    }
}

impl Eq for UtxoSet {}

impl UtxoSet {
    /// Inicializa un conjunto UTXO vacío.
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            address_index: HashMap::new(),
            leaf_hash_cache: BTreeMap::new(),
            nullifier_set: NullifierSet::new(),
            commitment_tree: CommitmentTree::new(),
            leaf_commitments: Vec::new(),
            leaf_owners: Vec::new(),
            spent_leaf_indices: HashSet::new(),
            account_index: AccountIndexRegistry::new(),
            consumed_receipts: HashSet::new(),
        }
    }

    /// Comprueba si un recibo cross-shard ya fue acreditado/consumido en este shard.
    #[inline]
    pub fn is_receipt_consumed(&self, receipt_id: &Hash512) -> bool {
        self.consumed_receipts.contains(receipt_id)
    }

    /// Marca un recibo cross-shard como consumido (retorna `false` si ya existía).
    #[inline]
    pub fn mark_receipt_consumed(&mut self, receipt_id: Hash512) -> bool {
        self.consumed_receipts.insert(receipt_id)
    }

    /// Desmarca un recibo cross-shard (exclusivamente para rollback atómico).
    #[inline]
    pub fn unmark_receipt_consumed(&mut self, receipt_id: &Hash512) -> bool {
        self.consumed_receipts.remove(receipt_id)
    }

    /// Referencia al conjunto de recibos cross-shard ya consumidos.
    #[inline]
    pub fn consumed_receipts(&self) -> &HashSet<Hash512> {
        &self.consumed_receipts
    }

    /// Copia todo el estado confidencial (Shard 0) desde otro `UtxoSet` (usado por `split_utxo_set`).
    pub(crate) fn copy_confidential_state_from(&mut self, src: &UtxoSet) {
        self.nullifier_set = src.nullifier_set.clone();
        self.commitment_tree = src.commitment_tree.clone();
        self.leaf_commitments = src.leaf_commitments.clone();
        self.leaf_owners = src.leaf_owners.clone();
        self.spent_leaf_indices = src.spent_leaf_indices.clone();
    }

    /// Calcula la raíz criptográfica determinista de `consumed_receipts`.
    pub fn consumed_receipts_root(&self) -> Hash512 {
        if self.consumed_receipts.is_empty() {
            return Hash512::ZERO;
        }
        let mut sorted: Vec<Hash512> = self.consumed_receipts.iter().copied().collect();
        sorted.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let mut buf = Vec::with_capacity(4 + sorted.len() * 64);
        buf.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
        for id in sorted {
            buf.extend_from_slice(id.as_bytes());
        }
        hash512_with_domain(DOMAIN_CONSUMED_RECEIPTS_ROOT, &buf)
    }

    /// Acredita atómicamente un `CrossShardReceipt` entrante destinado a `expected_shard`,
    /// verificando que `recipient` pertenezca efectivamente a `expected_shard` bajo `active_shards`,
    /// marcando su `receipt_id` en `consumed_receipts` y creando el UTXO correspondiente.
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
            if self.consumed_receipts.contains(&rid) {
                return Err(UtxoError::DoubleSpendAttempt(outpoint));
            }
            // Solo anti-replay: no acredita saldo UTXO en el libro mayor.
            self.consumed_receipts.insert(rid);
            return Ok(outpoint);
        }
        if receipt.amount.is_zero() || receipt.recipient.is_zero() {
            return Err(UtxoError::InvalidFeeCalculation);
        }
        // Verificar que `recipient` pertenezca a `expected_shard` bajo `active_shards` actual
        // y que `receipt.dest_shard` sea un shard válido (o ancestro previo a un split S -> 2S),
        // SIN mutar `receipt.dest_shard` para preservar inmutabilidad de `receipt_id()` y `MerkleProof` (AUD4-C03).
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
        if self.consumed_receipts.contains(&rid) {
            return Err(UtxoError::DoubleSpendAttempt(OutPoint::new(
                rid,
                receipt.output_index,
            )));
        }
        self.consumed_receipts.insert(rid);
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
        self.insert_indexed(outpoint, entry);
        Ok(outpoint)
    }

    /// Referencia al registro determinista de índices de cuenta y posiciones UTXO.
    #[inline]
    pub fn account_index(&self) -> &AccountIndexRegistry {
        &self.account_index
    }

    /// Referencia mutable al registro determinista de índices de cuenta y posiciones UTXO.
    #[inline]
    pub fn account_index_mut(&mut self) -> &mut AccountIndexRegistry {
        &mut self.account_index
    }

    #[inline]
    pub(crate) fn cache_key(outpoint: &OutPoint) -> ([u8; 64], u32) {
        (*outpoint.tx_id.as_bytes(), outpoint.index)
    }

    #[inline]
    pub(crate) fn leaf_hash_cache(&self) -> &BTreeMap<([u8; 64], u32), Hash512> {
        &self.leaf_hash_cache
    }

    pub(crate) fn compute_leaf_hash(outpoint: &OutPoint, entry: &UtxoEntry) -> Hash512 {
        let mut buf = Vec::with_capacity(256);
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

        if let Some(ref pqc_comm) = entry.output.pqc_commitment {
            buf.push(1u8);
            buf.extend_from_slice(pqc_comm.as_bytes());
        } else {
            buf.push(0u8);
        }

        if let Some(ref kem_ct) = entry.output.kem_ciphertext {
            buf.push(1u8);
            buf.extend_from_slice(&(kem_ct.len() as u32).to_le_bytes());
            buf.extend_from_slice(kem_ct);
        } else {
            buf.push(0u8);
        }

        if let Some(ref payload) = entry.output.encrypted_payload {
            buf.push(1u8);
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(payload);
        } else {
            buf.push(0u8);
        }

        hash512_with_domain(DOMAIN_STATE_COMMITMENT, &buf)
    }

    fn insert_indexed(&mut self, outpoint: OutPoint, entry: UtxoEntry) {
        let addr = entry.output.recipient_pubkey_hash;
        let leaf_hash = Self::compute_leaf_hash(&outpoint, &entry);
        let key = Self::cache_key(&outpoint);
        if let Some(prev) = self.entries.insert(outpoint, entry) {
            if prev.output.recipient_pubkey_hash != addr {
                if let Some(set) = self.address_index.get_mut(&prev.output.recipient_pubkey_hash) {
                    set.remove(&outpoint);
                    if set.is_empty() {
                        self.address_index.remove(&prev.output.recipient_pubkey_hash);
                    }
                }
            }
        }
        self.address_index.entry(addr).or_default().insert(outpoint);
        self.leaf_hash_cache.insert(key, leaf_hash);
    }

    fn remove_indexed(&mut self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        let removed = self.entries.remove(outpoint)?;
        let addr = removed.output.recipient_pubkey_hash;
        if let Some(set) = self.address_index.get_mut(&addr) {
            set.remove(outpoint);
            if set.is_empty() {
                self.address_index.remove(&addr);
            }
        }
        self.leaf_hash_cache.remove(&Self::cache_key(outpoint));
        Some(removed)
    }

    /// Retorna una referencia al registro de Nullifiers gastados.
    #[inline]
    pub fn nullifier_set(&self) -> &NullifierSet {
        &self.nullifier_set
    }

    /// Retorna una referencia mutable al registro de Nullifiers.
    #[inline]
    pub fn nullifier_set_mut(&mut self) -> &mut NullifierSet {
        &mut self.nullifier_set
    }

    /// Retorna una referencia al árbol acumulador de compromisos post-cuánticos.
    #[inline]
    pub fn commitment_tree(&self) -> &CommitmentTree {
        &self.commitment_tree
    }

    /// Retorna una referencia mutable al árbol acumulador de compromisos.
    #[inline]
    pub fn commitment_tree_mut(&mut self) -> &mut CommitmentTree {
        &mut self.commitment_tree
    }

    /// Retorna el compromiso homomórfico Pedersen para una hoja en el acumulador.
    pub fn get_pedersen_commitment_for_leaf(&self, leaf_index: u64) -> Option<PedersenCommitment> {
        self.leaf_commitments.get(leaf_index as usize).copied()
    }

    /// Retorna una referencia a todos los compromisos homomórficos de hojas en el acumulador.
    #[inline]
    pub fn leaf_commitments(&self) -> &[PedersenCommitment] {
        &self.leaf_commitments
    }

    /// Comprueba si una hoja del acumulador ya fue consumida previamente (VULN-15).
    #[inline]
    pub fn is_leaf_spent(&self, leaf_index: u64) -> bool {
        self.spent_leaf_indices.contains(&leaf_index)
    }

    /// Marca una hoja del acumulador como gastada.
    #[inline]
    pub fn mark_leaf_spent(&mut self, leaf_index: u64) -> bool {
        self.spent_leaf_indices.insert(leaf_index)
    }

    /// Desmarca una hoja del acumulador (utilizado exclusivamente en rollback atómico).
    #[inline]
    pub fn unmark_leaf_spent(&mut self, leaf_index: u64) -> bool {
        self.spent_leaf_indices.remove(&leaf_index)
    }

    /// Retorna el conjunto inmutable de índices de hojas gastadas del acumulador.
    #[inline]
    pub fn spent_leaf_indices(&self) -> &HashSet<u64> {
        &self.spent_leaf_indices
    }

    /// Trunca los compromisos y propietarios asociados al árbol de acumuladores (usado en rollback).
    pub fn rollback_leaf_commitments(&mut self, target_count: usize) {
        if target_count < self.leaf_commitments.len() {
            self.leaf_commitments.truncate(target_count);
        }
        if target_count < self.leaf_owners.len() {
            self.leaf_owners.truncate(target_count);
        }
    }

    /// Retorna el propietario registrado (`recipient_pubkey_hash` / `one_time_key`) de una hoja del acumulador.
    pub fn get_leaf_owner(&self, leaf_index: u64) -> Option<Hash512> {
        self.leaf_owners.get(leaf_index as usize).copied()
    }

    /// Retorna una referencia a todos los propietarios de hojas en el acumulador.
    #[inline]
    pub fn leaf_owners(&self) -> &[Hash512] {
        &self.leaf_owners
    }

    /// Registra un compromiso Pedersen y su propietario en sincronía con el acumulador.
    pub fn append_leaf_commitment_with_owner(
        &mut self,
        commitment: PedersenCommitment,
        owner: Hash512,
    ) {
        self.leaf_commitments.push(commitment);
        self.leaf_owners.push(owner);
    }

    /// Registra directamente un propietario de hoja (usado durante restauración de snapshots).
    pub fn append_leaf_owner(&mut self, owner: Hash512) {
        self.leaf_owners.push(owner);
    }

    /// Registra directamente un compromiso homomórfico al acumulador (usado en snapshots v2).
    pub fn append_leaf_commitment(&mut self, commitment: PedersenCommitment) {
        self.leaf_commitments.push(commitment);
    }

    /// Inserta directamente un UTXO en el conjunto.
    pub fn insert(&mut self, outpoint: OutPoint, entry: UtxoEntry) {
        self.insert_indexed(outpoint, entry);
    }

    /// Inserta un UTXO retornando Result para interoperabilidad con pruebas y APIs.
    pub fn add_utxo(&mut self, outpoint: OutPoint, entry: UtxoEntry) -> Result<(), UtxoError> {
        self.insert_indexed(outpoint, entry);
        Ok(())
    }

    /// Calcula el saldo acumulado para una dirección pública específica en O(k) usando el índice de direcciones.
    pub fn get_balance(&self, address: &rots_crypto_hash::Hash512) -> Amount {
        let mut total = Amount::ZERO;
        if let Some(outpoints) = self.address_index.get(address) {
            for outpoint in outpoints {
                if let Some(entry) = self.entries.get(outpoint) {
                    total = total.saturating_add(entry.output.amount);
                }
            }
        }
        total
    }

    /// Retorna la lista de outpoints y montos no gastados pertenecientes a una dirección en O(k).
    pub fn get_utxos_for_address(&self, address: &rots_crypto_hash::Hash512) -> Vec<(OutPoint, Amount)> {
        let mut results = Vec::new();
        if let Some(outpoints) = self.address_index.get(address) {
            results.reserve(outpoints.len());
            for outpoint in outpoints {
                if let Some(entry) = self.entries.get(outpoint) {
                    results.push((*outpoint, entry.output.amount));
                }
            }
        }
        results
    }

    /// Remueve un UTXO del conjunto.
    pub fn remove(&mut self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        self.remove_indexed(outpoint)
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
    /// utilizando MerkleTree512 con separación estricta de dominios (DOMAIN_STATE_COMMITMENT),
    /// comprometiendo de manera unificada el árbol de UTXOs activos, el NullifierSet y el CommitmentTree.
    pub fn state_root(&self) -> Hash512 {
        let utxo_root = if self.entries.is_empty() {
            Hash512::ZERO
        } else {
            let leaf_hashes: Vec<Hash512> = self.leaf_hash_cache.values().copied().collect();
            MerkleTree512::from_leaves(&leaf_hashes)
                .map(|tree| tree.root())
                .unwrap_or(Hash512::ZERO)
        };

        let base_root = if self.nullifier_set.is_empty()
            && self.commitment_tree.is_empty()
            && self.leaf_commitments.is_empty()
            && self.leaf_owners.is_empty()
            && self.spent_leaf_indices.is_empty()
        {
            utxo_root
        } else {
            let nullifier_root = self.nullifier_set.compute_root();
            let commitment_root = self.commitment_tree.root();

            // Comprometer determinísticamente leaf_commitments, leaf_owners y spent_leaf_indices (A-03)
            let mut aux_buf = Vec::with_capacity(
                12 + self.leaf_commitments.len() * 64
                    + self.leaf_owners.len() * 64
                    + self.spent_leaf_indices.len() * 8,
            );
            aux_buf.extend_from_slice(&(self.leaf_commitments.len() as u32).to_le_bytes());
            for c in &self.leaf_commitments {
                aux_buf.extend_from_slice(&c.to_bytes());
            }
            aux_buf.extend_from_slice(&(self.leaf_owners.len() as u32).to_le_bytes());
            for owner in &self.leaf_owners {
                aux_buf.extend_from_slice(owner.as_bytes());
            }
            let mut sorted_spent: Vec<u64> = self.spent_leaf_indices.iter().copied().collect();
            sorted_spent.sort_unstable();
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

        let with_index = if self.account_index.is_empty() {
            base_root
        } else {
            let idx_root = self.account_index.compute_root();
            let mut buf = [0u8; 128];
            buf[0..64].copy_from_slice(base_root.as_bytes());
            buf[64..128].copy_from_slice(idx_root.as_bytes());
            hash512_with_domain(DOMAIN_STATE_COMMITMENT, &buf)
        };

        if self.consumed_receipts.is_empty() {
            with_index
        } else {
            let rc_root = self.consumed_receipts_root();
            let mut buf = [0u8; 128];
            buf[0..64].copy_from_slice(with_index.as_bytes());
            buf[64..128].copy_from_slice(rc_root.as_bytes());
            hash512_with_domain(DOMAIN_CONSUMED_RECEIPTS_ROOT, &buf)
        }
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
    /// Retorna la comisión calculada (`total_inputs - total_outputs` o comisión explícita ZK/PQC).
    pub fn validate_transaction(
        &self,
        tx: &Transaction,
        current_height: BlockHeight,
    ) -> Result<Amount, UtxoError> {
        self.validate_transaction_with_batch(tx, current_height, false)
    }

    /// Valida una transacción regular indicando si el bloque ya verificó su `BatchSignatureProof` STARK (Shard 0 / Monolithic).
    pub fn validate_transaction_with_batch(
        &self,
        tx: &Transaction,
        current_height: BlockHeight,
        batch_sig_verified: bool,
    ) -> Result<Amount, UtxoError> {
        self.validate_transaction_for_shard(tx, current_height, batch_sig_verified, ShardId::BEACON)
    }

    /// Valida una transacción regular vinculando la verificación de firmas al dominio de `shard_id`.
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

        // M-03: Rechazar transacciones confidenciales en shards secundarios desde validación/mempool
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

        // Prevención de doble gasto dentro de la misma transacción (separando outpoints transparentes de nullifiers PQC y hojas del acumulador VULN-15)
        let mut seen_inputs = HashSet::new();
        let mut seen_nullifiers = HashSet::new();
        let mut seen_leaf_indices = HashSet::new();
        for input in &tx.inputs {
            if input.is_confidential() {
                let nullifier = input.nullifier.as_ref().ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed("Entrada confidencial carece de Nullifier".into())
                })?;
                if !seen_nullifiers.insert(*nullifier) {
                    return Err(UtxoError::NullifierAlreadySpent(*nullifier));
                }
                let branch = input.merkle_branch.as_ref().ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed("Entrada confidencial carece de MerkleBranch".into())
                })?;
                if !seen_leaf_indices.insert(branch.leaf_index) {
                    return Err(UtxoError::ConfidentialVerificationFailed(format!(
                        "Doble gasto de la hoja #{} dentro de la misma transacción",
                        branch.leaf_index
                    )));
                }
            } else {
                // C-UTXO-02: Una entrada transparente NO puede portar campos confidenciales espurios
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

        // Pre-chequeo rápido O(n) de suficiencia de fondos transparentes ANTES de verificar firmas PQC
        if !tx.is_confidential() && !tx.inputs.iter().any(|i| i.is_confidential()) {
            let mut pre_in = Amount::ZERO;
            let mut any_utxo_conf = false;
            for input in &tx.inputs {
                let utxo = self
                    .entries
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

        // Verificamos cada entrada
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
                TxVerifier::verify_pqc_confidential_input(
                    tx,
                    idx,
                    input,
                    &self.commitment_tree,
                    &self.nullifier_set,
                    &self.spent_leaf_indices,
                    leaf_owner,
                )?;
            } else {
                let utxo = self
                    .entries
                    .get(&input.previous_outpoint)
                    .ok_or(UtxoError::UtxoNotFound(input.previous_outpoint))?;

                if utxo.output.is_pqc_confidential() || utxo.output.pqc_commitment.is_some() {
                    return Err(UtxoError::ConfidentialVerificationFailed(
                        "Una salida confidencial PQC solo puede gastarse con nullifier y prueba Merkle en el acumulador".into(),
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

        // Validación de confidencialidad Zero-Knowledge (Pedersen + Bulletproofs + PQC Dual Binding)
        // Se aplica uniformemente a transacciones confidenciales clásicas y post-cuánticas (mitigación de UTX-02).
        if is_confidential {
            // 1. Cada salida confidencial DEBE tener un compromiso Poseidon2 vinculante.
            // Si incluye RangeProof individual (legado), se verifica en lote; si es None (modo batcheado Fase 4),
            // el rango de 128 bits y apertura Poseidon2 quedan demostrados por `ConfidentialTxAir` en el paso 2.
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

                    // Si es una salida PQC confidencial (stealth), validar adicionalmente que contenga payload cifrado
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

            // 2. Toda transacción confidencial DEBE incluir obligatoriamente una firma de exceso Schnorr (excess_signature)
            let excess_sig = tx.excess_signature.as_ref().ok_or_else(|| {
                UtxoError::ConfidentialVerificationFailed(
                    "Transacción confidencial rechazada: requiere obligatoriamente una firma de exceso Schnorr (excess_signature) para certificar la conservación homomórfica de saldo sin inflación".into(),
                )
            })?;

            // 3. Recolectar compromisos de entrada
            let mut input_commitments = Vec::with_capacity(tx.inputs.len());
            for (idx, input) in tx.inputs.iter().enumerate() {
                if input.is_confidential() {
                    let branch = input.merkle_branch.as_ref().ok_or_else(|| {
                        UtxoError::ConfidentialVerificationFailed(format!(
                            "Entrada confidencial #{idx} carece de MerkleBranch"
                        ))
                    })?;
                    let in_comm = self.get_pedersen_commitment_for_leaf(branch.leaf_index).ok_or_else(|| {
                        UtxoError::ConfidentialVerificationFailed(format!(
                            "No se encontró compromiso homomórfico para la hoja #{} en el acumulador",
                            branch.leaf_index
                        ))
                    })?;
                    input_commitments.push(in_comm);
                } else if let Some(utxo) = self.entries.get(&input.previous_outpoint) {
                    if let Some(ref comm) = utxo.output.commitment {
                        input_commitments.push(*comm);
                    } else {
                        input_commitments.push(rots_crypto_zk::PedersenCommitment::commit_public(
                            utxo.output.amount.as_allianz(),
                        ));
                    }
                } else {
                    return Err(UtxoError::UtxoNotFound(input.previous_outpoint));
                }
            }

            // 4. Recolectar compromisos de salida y comisión explícita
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
                    output_commitments.push(rots_crypto_zk::PedersenCommitment::commit_public(
                        out.amount.as_allianz(),
                    ));
                }
            }

            let sighash = tx.sighash_for_shard(0, shard_id.as_u16()).map_err(|e| {
                UtxoError::SignatureVerificationFailed(format!("Error sighash ZK: {e}"))
            })?;

            // 5. Verificar conservación de balance homomórfico: sum(C_in) - sum(C_out) - Fee*G = Delta_r * H
            rots_crypto_zk::verify_transaction_balance(
                &input_commitments,
                &output_commitments,
                explicit_fee.as_allianz(),
                excess_sig,
                sighash.as_bytes(),
            )
            .map_err(|e| UtxoError::ConfidentialVerificationFailed(format!("Conservación de balance ZK fallida: {e}")))?;

            // Si todas las entradas son públicas, aseguramos que total_inputs cubra la comisión explícita.
            if !any_input_confidential && total_inputs < explicit_fee {
                return Err(UtxoError::InsufficientFunds {
                    total_inputs: total_inputs.as_atomic(),
                    total_outputs: explicit_fee.as_atomic(),
                });
            }

            return Ok(explicit_fee);
        }

        // Calculamos total de salidas explícitas para transacciones transparentes.
        // Las salidas transparentes dirigidas a Hash512::ZERO actúan como comisión explícita
        // (no se almacenan como UTXO gastable en apply_transaction) para garantizar conservación exacta del suministro.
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

        let fee = total_inputs
            .checked_sub(spendable_outputs)
            .map_err(|_| UtxoError::InvalidFeeCalculation)?;

        Ok(fee)
    }

    /// AUD-A04: Extrae un contexto ligero O(|inputs|) bajo lock sin clonar `UtxoSet` completo,
    /// apto para verificar transacciones transparentes y confidenciales completamente off-lock.
    pub fn build_tx_verify_snapshot(
        &self,
        tx: &Transaction,
    ) -> Result<TxVerifySnapshot, UtxoError> {
        let mut transparent_entries = HashMap::with_capacity(tx.inputs.len());
        let mut confidential_inputs = HashMap::new();

        for (idx, input) in tx.inputs.iter().enumerate() {
            if input.is_confidential() {
                let nullifier_spent = input
                    .nullifier
                    .as_ref()
                    .map(|nf| self.nullifier_set.is_spent(nf))
                    .unwrap_or(false);
                let (leaf_spent, leaf_value, leaf_owner, pedersen_commitment) =
                    if let Some(branch) = input.merkle_branch.as_ref() {
                        let spent = self.spent_leaf_indices.contains(&branch.leaf_index);
                        let val = self
                            .commitment_tree
                            .leaves()
                            .get(branch.leaf_index as usize)
                            .copied();
                        let owner = self.get_leaf_owner(branch.leaf_index);
                        let comm = self.get_pedersen_commitment_for_leaf(branch.leaf_index);
                        (spent, val, owner, comm)
                    } else {
                        (false, None, None, None)
                    };
                let anchor_valid = input
                    .anchor_root
                    .as_ref()
                    .map(|a| self.commitment_tree.is_valid_root(a))
                    .unwrap_or(false);
                confidential_inputs.insert(
                    idx,
                    ConfidentialInputSnapshot {
                        nullifier_spent,
                        leaf_spent,
                        anchor_valid,
                        leaf_value,
                        leaf_owner,
                        pedersen_commitment,
                    },
                );
            } else {
                let entry = self
                    .entries
                    .get(&input.previous_outpoint)
                    .ok_or(UtxoError::UtxoNotFound(input.previous_outpoint))?;
                transparent_entries.insert(input.previous_outpoint, entry.clone());
            }
        }

        Ok(TxVerifySnapshot {
            transparent_entries,
            confidential_inputs,
        })
    }

    /// AUD-A04: Valida una transacción (transparente o confidencial) completamente off-lock
    /// a partir de un `TxVerifySnapshot` O(|inputs|).
    pub fn validate_transaction_with_snapshot(
        snapshot: &TxVerifySnapshot,
        tx: &Transaction,
        current_height: BlockHeight,
        batch_sig_verified: bool,
        shard_id: ShardId,
    ) -> Result<Amount, UtxoError> {
        if tx.is_coinbase() {
            return Err(UtxoError::InvalidBlockCoinbaseRule);
        }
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
                let branch = input.merkle_branch.as_ref().ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed(
                        "Entrada confidencial carece de MerkleBranch".into(),
                    )
                })?;
                if !seen_leaf_indices.insert(branch.leaf_index) {
                    return Err(UtxoError::ConfidentialVerificationFailed(format!(
                        "Doble gasto de la hoja #{} dentro de la misma transacción",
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
                let utxo = snapshot
                    .transparent_entries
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

        for (idx, input) in tx.inputs.iter().enumerate() {
            if input.is_confidential() {
                any_input_confidential = true;
                let snap = snapshot.confidential_inputs.get(&idx).ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed(format!(
                        "Snapshot confidencial faltante para entrada #{idx}"
                    ))
                })?;
                let branch = input.merkle_branch.as_ref().ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed(
                        "Entrada confidencial carece de MerkleBranch".into(),
                    )
                })?;
                let leaf_owner = snap.leaf_owner.ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed(format!(
                        "Hoja #{} carece de propietario registrado en el acumulador",
                        branch.leaf_index
                    ))
                })?;
                TxVerifier::verify_pqc_confidential_input_from_snapshot(
                    tx,
                    idx,
                    input,
                    snap.nullifier_spent,
                    snap.leaf_spent,
                    snap.anchor_valid,
                    snap.leaf_value,
                    leaf_owner,
                )?;
            } else {
                let utxo = snapshot
                    .transparent_entries
                    .get(&input.previous_outpoint)
                    .ok_or(UtxoError::UtxoNotFound(input.previous_outpoint))?;
                if utxo.output.is_pqc_confidential() || utxo.output.pqc_commitment.is_some() {
                    return Err(UtxoError::ConfidentialVerificationFailed(
                        "Una salida confidencial PQC solo puede gastarse con nullifier y prueba Merkle en el acumulador".into(),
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
                    "Transacción confidencial rechazada: requiere obligatoriamente una firma de exceso Schnorr (excess_signature) para certificar la conservación homomórfica de saldo sin inflación".into(),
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
                    let in_comm = snapshot
                        .confidential_inputs
                        .get(&idx)
                        .and_then(|s| s.pedersen_commitment)
                        .ok_or_else(|| {
                            UtxoError::ConfidentialVerificationFailed(format!(
                                "No se encontró compromiso homomórfico para la hoja #{} en el acumulador",
                                branch.leaf_index
                            ))
                        })?;
                    input_commitments.push(in_comm);
                } else if let Some(utxo) = snapshot.transparent_entries.get(&input.previous_outpoint) {
                    if let Some(ref comm) = utxo.output.commitment {
                        input_commitments.push(*comm);
                    } else {
                        input_commitments.push(rots_crypto_zk::PedersenCommitment::commit_public(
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
                    output_commitments.push(rots_crypto_zk::PedersenCommitment::commit_public(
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
        let fee = total_inputs
            .checked_sub(spendable_outputs)
            .map_err(|_| UtxoError::InvalidFeeCalculation)?;
        Ok(fee)
    }

    /// Aplica una transacción regular al conjunto UTXO consumiendo entradas y creando nuevas salidas,
    /// actualizando el NullifierSet y el CommitmentTree para transacciones confidenciales PQC.
    pub fn apply_transaction(
        &mut self,
        tx: &Transaction,
        current_height: BlockHeight,
    ) -> Result<Amount, UtxoError> {
        self.apply_transaction_with_batch(tx, current_height, false)
    }

    /// Aplica una transacción regular indicando si las firmas `Poseidon2-XMSS` del bloque
    /// ya fueron demostradas por `BatchSignatureProof`.
    pub fn apply_transaction_with_batch(
        &mut self,
        tx: &Transaction,
        current_height: BlockHeight,
        batch_sig_verified: bool,
    ) -> Result<Amount, UtxoError> {
        let fee = self.validate_transaction_with_batch(tx, current_height, batch_sig_verified)?;

        // Verificar capacidad del acumulador ANTES de mutar el estado para mantener atomicidad
        let new_pqc_count = tx
            .outputs
            .iter()
            .filter(|o| !(o.recipient_pubkey_hash.is_zero() && !o.is_confidential()) && o.pqc_commitment.is_some())
            .count() as u64;
        let max_leaves = 1u64 << rots_crypto_zk::ACCUMULATOR_TREE_DEPTH;
        if self.commitment_tree.len().saturating_add(new_pqc_count) > max_leaves {
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Capacidad máxima del árbol acumulador alcanzada".into(),
            ));
        }

        // Consumir entradas
        for input in &tx.inputs {
            if input.is_confidential() {
                if let Some(ref nullifier) = input.nullifier {
                    self.nullifier_set.mark_spent(*nullifier)?;
                }
                if let Some(ref branch) = input.merkle_branch {
                    self.mark_leaf_spent(branch.leaf_index);
                }
            } else {
                self.remove_indexed(&input.previous_outpoint);
            }
        }

        // Crear nuevas salidas
        let tx_id = tx.tx_id();
        for (index, output) in tx.outputs.iter().enumerate() {
            if output.recipient_pubkey_hash.is_zero() && !output.is_confidential() {
                // Es salida de comisión explícita a la red/minero, no se almacena como UTXO gastable
                continue;
            }

            if output.is_pqc_confidential() {
                let pqc_comm = output.pqc_commitment.ok_or_else(|| {
                    UtxoError::ConfidentialVerificationFailed(
                        "Salida PQC confidencial carece de pqc_commitment".into(),
                    )
                })?;
                self.commitment_tree.append(pqc_comm).map_err(|e| {
                    UtxoError::ConfidentialVerificationFailed(format!(
                        "Error agregando compromiso al acumulador: {e}"
                    ))
                })?;
                let pedersen = output
                    .commitment
                    .unwrap_or_else(|| PedersenCommitment::commit_public(output.amount.as_atomic()));
                self.leaf_commitments.push(pedersen);
                self.leaf_owners.push(output.recipient_pubkey_hash);
            } else {
                let outpoint = OutPoint::new(tx_id, index as u32);
                let entry = UtxoEntry::new_regular(output.clone(), current_height);
                self.insert_indexed(outpoint, entry);
            }
        }

        Ok(fee)
    }

    /// Aplica una transacción regular dentro del shard `shard_id` cuando `active_shards >= 1`:
    /// - En `Monolithic` (`active_shards <= 1`), se comporta exactamente igual a `apply_transaction_with_batch`.
    /// - En `Sharded` (`active_shards > 1`), valida que todas las entradas pertenezcan a `shard_id`,
    ///   acredita localmente las salidas hacia `shard_id`, y emite `CrossShardReceipt` (*burn-and-mint*)
    ///   para las salidas dirigidas a otro shard `dest_shard != shard_id`.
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

        validate_tx_inputs_for_shard(tx, self, shard_id, active_shards)?;
        let fee = self.validate_transaction_for_shard(tx, current_height, batch_sig_verified, shard_id)?;

        let new_pqc_count = tx
            .outputs
            .iter()
            .filter(|o| {
                !(o.recipient_pubkey_hash.is_zero() && !o.is_confidential())
                    && o.pqc_commitment.is_some()
            })
            .count() as u64;
        let max_leaves = 1u64 << rots_crypto_zk::ACCUMULATOR_TREE_DEPTH;
        if self.commitment_tree.len().saturating_add(new_pqc_count) > max_leaves {
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Capacidad máxima del árbol acumulador alcanzada".into(),
            ));
        }

        for input in &tx.inputs {
            if input.is_confidential() {
                if let Some(ref nullifier) = input.nullifier {
                    self.nullifier_set.mark_spent(*nullifier)?;
                }
                if let Some(ref branch) = input.merkle_branch {
                    self.mark_leaf_spent(branch.leaf_index);
                }
            } else {
                self.remove_indexed(&input.previous_outpoint);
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
                self.commitment_tree.append(pqc_comm).map_err(|e| {
                    UtxoError::ConfidentialVerificationFailed(format!(
                        "Error agregando compromiso al acumulador: {e}"
                    ))
                })?;
                let pedersen = output
                    .commitment
                    .unwrap_or_else(|| PedersenCommitment::commit_public(output.amount.as_atomic()));
                self.leaf_commitments.push(pedersen);
                self.leaf_owners.push(output.recipient_pubkey_hash);
            } else if output.is_confidential() {
                // C-07: Salidas confidenciales clásicas (Pedersen) viven siempre en Shard 0 (nunca CrossShardReceipt)
                let outpoint = OutPoint::new(tx_id, index as u32);
                let entry = UtxoEntry::new_regular(output.clone(), current_height);
                self.insert_indexed(outpoint, entry);
            } else {
                let dest_shard = shard_of_address(&output.recipient_pubkey_hash, active_shards);
                if dest_shard == shard_id {
                    let outpoint = OutPoint::new(tx_id, index as u32);
                    let entry = UtxoEntry::new_regular(output.clone(), current_height);
                    self.insert_indexed(outpoint, entry);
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

    /// Inserta las salidas transparentes de una transacción Coinbase ya validada (sujetas a madurez de 100 bloques).
    pub fn apply_coinbase(&mut self, coinbase_tx: &Transaction, height: BlockHeight) {
        let tx_id = coinbase_tx.tx_id();
        for (index, output) in coinbase_tx.outputs.iter().enumerate() {
            // AUD9-B04: Alinear con modo Sharded omitiendo salidas coinbase de monto 0 o dirección nula.
            if output.amount.is_zero() || output.recipient_pubkey_hash.is_zero() {
                continue;
            }
            let outpoint = OutPoint::new(tx_id, index as u32);
            let entry = UtxoEntry::new_coinbase(output.clone(), height);
            self.insert_indexed(outpoint, entry);
        }
    }
}

#[cfg(test)]
mod aud13_tests {
    use super::*;
    use rots_crypto_hash::hash512;
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_tx::TxInput;

    #[test]
    fn test_aud13_m06_zero_amount_cross_shard_output_omits_receipt() {
        let active_shards = 2u16;
        let shard_0 = ShardId::new(0);

        let alice_kp = MlDsa87KeyPair::generate().unwrap();
        let alice_addr = hash512(alice_kp.public_key().as_bytes());
        let sender_shard = shard_of_address(&alice_addr, active_shards);
        let remote_shard = ShardId::new((sender_shard.as_u16() + 1) % active_shards);

        // Encontrar una dirección destino perteneciente al otro shard
        let mut remote_addr = Hash512::ZERO;
        for i in 0u64..1000 {
            let cand = hash512(&i.to_le_bytes());
            if shard_of_address(&cand, active_shards) == remote_shard {
                remote_addr = cand;
                break;
            }
        }
        assert_ne!(remote_addr, Hash512::ZERO);
        assert_ne!(shard_of_address(&remote_addr, active_shards), sender_shard);

        let mut set = UtxoSet::new();
        let fund_op = OutPoint::new(hash512(b"aud13_m06_fund"), 0);
        let fund_amt = Amount::from_tokens(10).unwrap();
        set.insert(
            fund_op,
            UtxoEntry::new_regular(TxOutput::new(fund_amt, alice_addr), BlockHeight::new(0)),
        );

        // Construir `Transaction` con una salida de monto 1 y mutar `amount` a `Amount::ZERO`
        // para verificar defensa en profundidad en `apply_transaction_for_shard`.
        let mut tx = Transaction::new(
            1,
            vec![TxInput::new(
                fund_op,
                vec![],
                alice_kp.public_key().as_bytes().to_vec(),
            )],
            vec![
                TxOutput::new(Amount::from_atomic(1), remote_addr),
                TxOutput::new(Amount::from_tokens(9).unwrap(), alice_addr),
            ],
            BlockHeight::new(0),
        )
        .unwrap();
        tx.outputs[0].amount = Amount::ZERO;
        let sighash = tx.sighash(0).unwrap();
        let sig = alice_kp.sign(sighash.as_bytes()).unwrap();
        tx.inputs[0].signature = sig.as_bytes().to_vec();

        let res = set.apply_transaction_for_shard(
            &tx,
            BlockHeight::new(1),
            false,
            sender_shard,
            active_shards,
        );
        assert!(
            res.is_err(),
            "AUD13-M06: una salida cross-shard transparente de monto cero debe rechazarse sin emitir recibo"
        );
        assert!(set.contains(&fund_op));
        let _ = shard_0;
    }
}
