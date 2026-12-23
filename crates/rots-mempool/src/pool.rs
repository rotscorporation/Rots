//! Implementación de la Mempool con ordenación por comisiones y resolución de conflictos.

use std::collections::{HashMap, HashSet};
use fips203::ml_kem_1024;
use rots_crypto_hash::Hash512;
use rots_crypto_threshold::decryption::DecryptionShare;
use rots_crypto_threshold::dkg::ThresholdKeySet;
use rots_tx::{OutPoint, Transaction};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{UtxoError, UtxoSet};

use crate::config::MempoolConfig;
use crate::entry::{EncryptedMempoolEntry, MempoolEntry};
use crate::error::MempoolError;

/// Mempool de transacciones en memoria con soporte para mempool a ciegas anti-MEV y cifrado por umbral.
#[derive(Clone, Debug)]
pub struct Mempool {
    config: MempoolConfig,
    by_id: HashMap<Hash512, MempoolEntry>,
    short_id_index: HashMap<[u8; 16], Hash512>,
    encrypted_by_id: HashMap<Hash512, EncryptedMempoolEntry>,
    spent_outpoints: HashMap<OutPoint, Hash512>,
    spent_nullifiers: HashMap<rots_crypto_zk::PqcNullifier, Hash512>,
    spent_leaves: HashMap<u64, Hash512>,
    current_memory_bytes: usize,
}

impl Mempool {
    /// Inicializa la mempool con la configuración proporcionada.
    pub fn new(config: MempoolConfig) -> Self {
        Self {
            config,
            by_id: HashMap::new(),
            short_id_index: HashMap::new(),
            encrypted_by_id: HashMap::new(),
            spent_outpoints: HashMap::new(),
            spent_nullifiers: HashMap::new(),
            spent_leaves: HashMap::new(),
            current_memory_bytes: 0,
        }
    }

    /// Limpia completamente todas las transacciones y reservas de la mempool (p. ej. tras State Sync, ALTA-02).
    pub fn clear(&mut self) {
        self.by_id.clear();
        self.short_id_index.clear();
        self.encrypted_by_id.clear();
        self.spent_outpoints.clear();
        self.spent_nullifiers.clear();
        self.spent_leaves.clear();
        self.current_memory_bytes = 0;
    }

    /// Inserta una transacción cuya criptografía PQC/STARK ya fue verificada fuera de los locks (ALTA-04),
    /// re-comprobando atómicamente bajo lock que sus entradas UTXO/nullifiers/hojas sigan vigentes (cero TOCTOU).
    pub fn insert_for_shard_preverified(
        &mut self,
        tx: Transaction,
        utxo_set: &UtxoSet,
        current_height: BlockHeight,
        timestamp: u64,
        verified_fee: Amount,
    ) -> Result<Hash512, MempoolError> {
        self.clean_expired(timestamp);

        let tx_id = tx.tx_id();
        // B-01 / AUD-B03: Guardas O(1) de defensa en profundidad en método público
        if tx.is_coinbase() || tx.inputs.is_empty() || tx.outputs.is_empty() {
            return Err(MempoolError::UtxoValidationFailed(
                UtxoError::MonetaryError(
                    "Coinbase o transacción sin entradas/salidas rechazada en mempool".into(),
                ),
            ));
        }
        if tx.lock_time > current_height {
            return Err(MempoolError::UtxoValidationFailed(
                UtxoError::MonetaryError(format!(
                    "lock_time {} aún no alcanzado en altura {}",
                    tx.lock_time, current_height
                )),
            ));
        }
        if self.by_id.contains_key(&tx_id) {
            return Err(MempoolError::TransactionAlreadyExists(tx_id));
        }

        let tx_size = tx.size_bytes().max(1);
        if self.config.max_transactions == 0
            || tx_size > self.config.max_memory_bytes
            || tx_size > self.config.max_block_weight_bytes
        {
            return Err(MempoolError::MempoolFull);
        }

        let mut seen_ops = HashSet::with_capacity(tx.inputs.len());
        let mut seen_nfs = HashSet::new();
        let mut seen_leaves = HashSet::new();
        for input in &tx.inputs {
            if !input.is_confidential()
                && (input.merkle_branch.is_some()
                    || input.anchor_root.is_some()
                    || input.stealth_opening.is_some())
            {
                return Err(MempoolError::UtxoValidationFailed(
                    UtxoError::ConfidentialVerificationFailed(
                        "Entrada transparente con campos confidenciales espurios rechazada".into(),
                    ),
                ));
            }
            if let Some(ref nullifier) = input.nullifier {
                if !seen_nfs.insert(*nullifier) {
                    return Err(MempoolError::UtxoValidationFailed(
                        UtxoError::NullifierAlreadySpent(*nullifier),
                    ));
                }
                if let Some(&existing_tx_id) = self.spent_nullifiers.get(nullifier) {
                    return Err(MempoolError::NullifierConflict {
                        nullifier: *nullifier,
                        existing_tx_id,
                    });
                }
                if utxo_set.nullifier_set().is_spent(nullifier) {
                    return Err(MempoolError::UtxoValidationFailed(
                        UtxoError::ConfidentialVerificationFailed(
                            "Nullifier ya consumido en el estado UTXO".into(),
                        ),
                    ));
                }
            } else if !input.is_confidential() {
                if !seen_ops.insert(input.previous_outpoint) {
                    return Err(MempoolError::UtxoValidationFailed(
                        UtxoError::DoubleSpendAttempt(input.previous_outpoint),
                    ));
                }
                if let Some(&existing_tx_id) = self.spent_outpoints.get(&input.previous_outpoint) {
                    return Err(MempoolError::OutpointConflict {
                        outpoint: Box::new(input.previous_outpoint),
                        existing_tx_id,
                    });
                }
                let utxo = utxo_set
                    .get(&input.previous_outpoint)
                    .ok_or(MempoolError::UtxoValidationFailed(UtxoError::UtxoNotFound(
                        input.previous_outpoint,
                    )))?;
                if !utxo.is_mature(current_height) {
                    return Err(MempoolError::UtxoValidationFailed(
                        UtxoError::CoinbaseImmature {
                            current_height: current_height.as_u64(),
                            created_height: utxo.block_height.as_u64(),
                            required_maturity: rots_utxo::UtxoEntry::COINBASE_MATURITY,
                        },
                    ));
                }
            }
            if input.is_confidential() {
                // B-01 / AUD-B03: Re-verificar `anchor_root` y exigir `merkle_branch` bajo lock
                let anchor = input.anchor_root.as_ref().ok_or_else(|| {
                    MempoolError::UtxoValidationFailed(UtxoError::ConfidentialVerificationFailed(
                        "Entrada confidencial carece de anchor_root".into(),
                    ))
                })?;
                if !utxo_set.commitment_tree().is_valid_root(anchor) {
                    return Err(MempoolError::UtxoValidationFailed(
                        UtxoError::InvalidAnchorRoot(*anchor),
                    ));
                }
                let branch = input.merkle_branch.as_ref().ok_or_else(|| {
                    MempoolError::UtxoValidationFailed(UtxoError::ConfidentialVerificationFailed(
                        "Entrada confidencial carece de MerkleBranch".into(),
                    ))
                })?;
                if !seen_leaves.insert(branch.leaf_index) {
                    return Err(MempoolError::UtxoValidationFailed(
                        UtxoError::ConfidentialVerificationFailed(format!(
                            "Doble gasto de la hoja #{} dentro de la misma transacción",
                            branch.leaf_index
                        )),
                    ));
                }
                if let Some(&existing_tx_id) = self.spent_leaves.get(&branch.leaf_index) {
                    return Err(MempoolError::OutpointConflict {
                        outpoint: Box::new(OutPoint::null()),
                        existing_tx_id,
                    });
                }
                if utxo_set.is_leaf_spent(branch.leaf_index) {
                    return Err(MempoolError::UtxoValidationFailed(
                        UtxoError::ConfidentialVerificationFailed(
                            "Hoja del acumulador ya gastada en el estado UTXO".into(),
                        ),
                    ));
                }
            }
        }

        let entry = MempoolEntry::new(tx, verified_fee, timestamp);
        if entry.fee_rate < self.config.min_fee_rate_per_byte {
            return Err(MempoolError::FeeRateTooLow {
                fee_rate: entry.fee_rate,
                min_required: self.config.min_fee_rate_per_byte,
            });
        }
        if !self.can_make_room_for(entry.size_bytes, entry.fee_rate) {
            return Err(MempoolError::MempoolFull);
        }
        while self.len() + self.encrypted_len() >= self.config.max_transactions
            || self.current_memory_bytes.saturating_add(entry.size_bytes) > self.config.max_memory_bytes
        {
            if !self.evict_lowest_fee(entry.fee_rate) {
                return Err(MempoolError::MempoolFull);
            }
        }

        for outpoint in &entry.spent_outpoints {
            self.spent_outpoints.insert(*outpoint, tx_id);
        }
        for nullifier in &entry.spent_nullifiers {
            self.spent_nullifiers.insert(*nullifier, tx_id);
        }
        for leaf_idx in &entry.spent_leaves {
            self.spent_leaves.insert(*leaf_idx, tx_id);
        }
        self.current_memory_bytes += entry.size_bytes;
        let mut short_id = [0u8; 16];
        short_id.copy_from_slice(&tx_id.as_bytes()[..16]);
        self.short_id_index.insert(short_id, tx_id);
        self.by_id.insert(tx_id, entry);

        Ok(tx_id)
    }

    /// Inserta una nueva transacción validando previamente contra el estado UTXO y verificando ausencias de conflicto (Shard 0 / Monolithic).
    pub fn insert(
        &mut self,
        tx: Transaction,
        utxo_set: &UtxoSet,
        current_height: BlockHeight,
        timestamp: u64,
    ) -> Result<Hash512, MempoolError> {
        self.insert_for_shard(tx, utxo_set, current_height, timestamp, 0)
    }

    /// Inserta una nueva transacción validándola contra el dominio criptográfico de `shard_id`.
    pub fn insert_for_shard(
        &mut self,
        tx: Transaction,
        utxo_set: &UtxoSet,
        current_height: BlockHeight,
        timestamp: u64,
        shard_id: u16,
    ) -> Result<Hash512, MempoolError> {
        // 1. Limpiar transacciones expiradas según el TTL
        self.clean_expired(timestamp);

        let tx_id = tx.tx_id();

        // 2. Evitar duplicados
        if self.by_id.contains_key(&tx_id) {
            return Err(MempoolError::TransactionAlreadyExists(tx_id));
        }

        // 2b. Filtros rápidos anti-DoS de tamaño y capacidad ANTES de ejecutar verificación criptográfica costosa (STARK/PQC)
        let pre_size_bytes = tx.size_bytes().max(1);
        if self.config.max_transactions == 0
            || pre_size_bytes > self.config.max_memory_bytes
            || pre_size_bytes > self.config.max_block_weight_bytes
        {
            return Err(MempoolError::MempoolFull);
        }

        // 3. Verificar que ninguna de sus entradas esté ya comprometida por otra transacción en mempool
        for input in &tx.inputs {
            if !input.is_confidential()
                && (input.merkle_branch.is_some()
                    || input.anchor_root.is_some()
                    || input.stealth_opening.is_some())
            {
                return Err(MempoolError::UtxoValidationFailed(
                    UtxoError::ConfidentialVerificationFailed(
                        "Entrada transparente con campos confidenciales espurios rechazada".into(),
                    ),
                ));
            }
            if let Some(ref nullifier) = input.nullifier {
                if let Some(&existing_tx_id) = self.spent_nullifiers.get(nullifier) {
                    return Err(MempoolError::NullifierConflict {
                        nullifier: *nullifier,
                        existing_tx_id,
                    });
                }
            } else if let Some(&existing_tx_id) = self.spent_outpoints.get(&input.previous_outpoint) {
                return Err(MempoolError::OutpointConflict {
                    outpoint: Box::new(input.previous_outpoint),
                    existing_tx_id,
                });
            }
            if input.is_confidential() {
                // B-01: Re-verificar `anchor_root` bajo lock para cerrar TOCTOU con ventana `MAX_CACHED_ROOTS`
                let anchor = input.anchor_root.as_ref().ok_or_else(|| {
                    MempoolError::UtxoValidationFailed(UtxoError::ConfidentialVerificationFailed(
                        "Entrada confidencial carece de anchor_root".into(),
                    ))
                })?;
                if !utxo_set.commitment_tree().is_valid_root(anchor) {
                    return Err(MempoolError::UtxoValidationFailed(
                        UtxoError::InvalidAnchorRoot(*anchor),
                    ));
                }
                if let Some(ref branch) = input.merkle_branch {
                    if let Some(&existing_tx_id) = self.spent_leaves.get(&branch.leaf_index) {
                        return Err(MempoolError::OutpointConflict {
                            outpoint: Box::new(OutPoint::null()),
                            existing_tx_id,
                        });
                    }
                }
            }
        }

        // 3b. Pre-chequeo O(n) de comisión mínima y capacidad ANTES de verificar firmas PQC/STARK (anti-DoS CPU)
        let tx_size = tx.size_bytes().max(1);
        if self.config.max_transactions == 0
            || tx_size > self.config.max_memory_bytes
            || tx_size > self.config.max_block_weight_bytes
        {
            return Err(MempoolError::MempoolFull);
        }
        let any_conf_in = tx.inputs.iter().any(|i| {
            i.is_confidential()
                || utxo_set
                    .get(&i.previous_outpoint)
                    .map(|u| u.output.is_confidential())
                    .unwrap_or(false)
        });
        let pre_fee = if tx.is_confidential() || any_conf_in {
            let mut explicit_fee = Amount::ZERO;
            for out in &tx.outputs {
                if out.recipient_pubkey_hash.is_zero() && !out.is_confidential() {
                    explicit_fee = explicit_fee
                        .checked_add(out.amount)
                        .map_err(|_| MempoolError::UtxoValidationFailed(UtxoError::InvalidFeeCalculation))?;
                }
            }
            explicit_fee
        } else {
            let mut total_in = Amount::ZERO;
            for input in &tx.inputs {
                let utxo = utxo_set
                    .get(&input.previous_outpoint)
                    .ok_or(MempoolError::UtxoValidationFailed(UtxoError::UtxoNotFound(
                        input.previous_outpoint,
                    )))?;
                total_in = total_in
                    .checked_add(utxo.output.amount)
                    .map_err(|_| MempoolError::UtxoValidationFailed(UtxoError::InvalidFeeCalculation))?;
            }
            let total_out = tx
                .total_output_amount()
                .map_err(|_| MempoolError::UtxoValidationFailed(UtxoError::InvalidFeeCalculation))?;
            if total_in < total_out {
                return Err(MempoolError::UtxoValidationFailed(
                    UtxoError::InsufficientFunds {
                        total_inputs: total_in.as_atomic(),
                        total_outputs: total_out.as_atomic(),
                    },
                ));
            }
            // M-05(a): Excluir salidas explícitas a `Hash512::ZERO` (comisión explícita) en paridad con UtxoSet
            let mut spendable_out = Amount::ZERO;
            for out in &tx.outputs {
                if out.recipient_pubkey_hash.is_zero() {
                    continue;
                }
                spendable_out = spendable_out
                    .checked_add(out.amount)
                    .map_err(|_| MempoolError::UtxoValidationFailed(UtxoError::InvalidFeeCalculation))?;
            }
            total_in
                .checked_sub(spendable_out)
                .map_err(|_| MempoolError::UtxoValidationFailed(UtxoError::InvalidFeeCalculation))?
        };
        let pre_fee_rate = pre_fee.as_allianz() / (tx_size as u128);
        if pre_fee_rate < self.config.min_fee_rate_per_byte {
            return Err(MempoolError::FeeRateTooLow {
                fee_rate: pre_fee_rate,
                min_required: self.config.min_fee_rate_per_byte,
            });
        }
        if !self.can_make_room_for(tx_size, pre_fee_rate) {
            return Err(MempoolError::MempoolFull);
        }

        // 4. Validar criptografía PQC/STARK y balance contra el conjunto UTXO en el dominio de `shard_id`
        let fee = utxo_set.validate_transaction_for_shard(
            &tx,
            current_height,
            false,
            rots_utxo::ShardId::new(shard_id),
        )?;

        // 5. Crear entrada y validar tasa mínima de comisión
        let entry = MempoolEntry::new(tx, fee, timestamp);
        if entry.fee_rate < self.config.min_fee_rate_per_byte {
            return Err(MempoolError::FeeRateTooLow {
                fee_rate: entry.fee_rate,
                min_required: self.config.min_fee_rate_per_byte,
            });
        }

        // 6. Verificar límites de capacidad; rechazar ANTES de desalojar si nunca podría caber
        if self.config.max_transactions == 0
            || entry.size_bytes > self.config.max_memory_bytes
            || !self.can_make_room_for(entry.size_bytes, entry.fee_rate)
        {
            return Err(MempoolError::MempoolFull);
        }
        while self.len() + self.encrypted_len() >= self.config.max_transactions
            || self.current_memory_bytes.saturating_add(entry.size_bytes) > self.config.max_memory_bytes
        {
            if !self.evict_lowest_fee(entry.fee_rate) {
                return Err(MempoolError::MempoolFull);
            }
        }

        // 7. Registro de outpoints y Nullifiers consumidos
        for outpoint in &entry.spent_outpoints {
            self.spent_outpoints.insert(*outpoint, tx_id);
        }
        for nullifier in &entry.spent_nullifiers {
            self.spent_nullifiers.insert(*nullifier, tx_id);
        }
        for leaf_idx in &entry.spent_leaves {
            self.spent_leaves.insert(*leaf_idx, tx_id);
        }

        self.current_memory_bytes += entry.size_bytes;
        let mut short_id = [0u8; 16];
        short_id.copy_from_slice(&tx_id.as_bytes()[..16]);
        self.short_id_index.insert(short_id, tx_id);
        self.by_id.insert(tx_id, entry);

        Ok(tx_id)
    }

    /// Búsqueda en `O(1)` de una transacción en la mempool mediante su prefijo corto de 16 bytes
    /// (utilizado para reconstruir `GossipCompactBlock` sin escanear toda la mempool).
    #[inline]
    pub fn get_by_short_id(&self, short_id: &[u8; 16]) -> Option<&Transaction> {
        let tx_id = self.short_id_index.get(short_id)?;
        self.by_id.get(tx_id).map(|e| &e.transaction)
    }

    /// Remueve una transacción por su TxId liberando los outpoints y Nullifiers reservados.
    pub fn remove(&mut self, tx_id: &Hash512) -> Option<MempoolEntry> {
        if let Some(entry) = self.by_id.remove(tx_id) {
            let mut short_id = [0u8; 16];
            short_id.copy_from_slice(&tx_id.as_bytes()[..16]);
            if self.short_id_index.get(&short_id) == Some(tx_id) {
                self.short_id_index.remove(&short_id);
            }
            for outpoint in &entry.spent_outpoints {
                self.spent_outpoints.remove(outpoint);
            }
            for nullifier in &entry.spent_nullifiers {
                self.spent_nullifiers.remove(nullifier);
            }
            for leaf_idx in &entry.spent_leaves {
                self.spent_leaves.remove(leaf_idx);
            }
            self.current_memory_bytes = self.current_memory_bytes.saturating_sub(entry.size_bytes);
            Some(entry)
        } else {
            None
        }
    }

    /// Purga transacciones confirmadas en un nuevo bloque y aquellas invalidadas por doble gasto.
    pub fn remove_mined_transactions(&mut self, block_txs: &[Transaction]) {
        self.remove_mined_and_conflicting_transactions(block_txs);
    }

    /// Purga transacciones confirmadas y remueve cualquier transacción pendiente (clara o cifrada)
    /// que dependa de outpoints o Nullifiers ya consumidos en el bloque finalizado (prevención de fuga de transacciones VULN-08).
    pub fn remove_mined_and_conflicting_transactions(&mut self, block_txs: &[Transaction]) {
        let mut conflicting_ids = std::collections::HashSet::new();

        // 1. Recolectar todos los outpoints y Nullifiers gastados por las transacciones del bloque
        for tx in block_txs {
            conflicting_ids.insert(tx.tx_id());

            for input in &tx.inputs {
                if input.is_coinbase() {
                    continue;
                }
                if let Some(ref nullifier) = input.nullifier {
                    if let Some(&conflicting_id) = self.spent_nullifiers.get(nullifier) {
                        conflicting_ids.insert(conflicting_id);
                    }
                } else if !input.is_confidential() {
                    if let Some(&conflicting_id) = self.spent_outpoints.get(&input.previous_outpoint) {
                        conflicting_ids.insert(conflicting_id);
                    }
                }
                if input.is_confidential() {
                    if let Some(ref branch) = input.merkle_branch {
                        if let Some(&conflicting_id) = self.spent_leaves.get(&branch.leaf_index) {
                            conflicting_ids.insert(conflicting_id);
                        }
                    }
                }
            }
        }

        // 2. Expulsar de la mempool regular y de la mempool cifrada todas las transacciones conflictivas
        for tx_id in conflicting_ids {
            self.remove(&tx_id);
            self.remove_encrypted(&tx_id);
        }
    }

    /// Selecciona de forma codiciosa (greedy) las transacciones más rentables ordenadas por tasa de comisión (fee rate).
    pub fn select_block_transactions(&self, max_weight_bytes: usize) -> Vec<Transaction> {
        let mut entries: Vec<&MempoolEntry> = self.by_id.values().collect();

        // Ordenamos descendentemente por fee_rate, luego FIFO por timestamp y desempate determinista por tx_id
        entries.sort_by(|a, b| {
            b.fee_rate
                .cmp(&a.fee_rate)
                .then_with(|| a.received_timestamp.cmp(&b.received_timestamp))
                .then_with(|| a.tx_id.as_bytes().cmp(b.tx_id.as_bytes()))
        });

        let mut selected = Vec::new();
        let mut accumulated_bytes: usize = 0;

        for entry in entries {
            if let Some(next_bytes) = accumulated_bytes.checked_add(entry.size_bytes) {
                if next_bytes <= max_weight_bytes {
                    accumulated_bytes = next_bytes;
                    selected.push(entry.transaction.clone());
                }
            }
        }

        selected
    }

    /// Cantidad de transacciones en la mempool.
    #[inline]
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Comprueba si la mempool está vacía.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Comprueba si una transacción existe en la mempool.
    #[inline]
    pub fn contains(&self, tx_id: &Hash512) -> bool {
        self.by_id.contains_key(tx_id)
    }

    /// Consulta una entrada en la mempool.
    #[inline]
    pub fn get(&self, tx_id: &Hash512) -> Option<&MempoolEntry> {
        self.by_id.get(tx_id)
    }

    /// Retorna un iterador sobre todas las entradas de la mempool.
    pub fn entries(&self) -> impl Iterator<Item = &MempoolEntry> {
        self.by_id.values()
    }

    /// Inserta una transacción cifrada en la mempool a ciegas validando también madurez Coinbase
    /// en `current_height` (AUD-B04) y usando el reloj confiable `current_timestamp`.
    pub fn insert_encrypted_at_height(
        &mut self,
        mut entry: EncryptedMempoolEntry,
        utxo_set: &UtxoSet,
        current_height: BlockHeight,
        current_timestamp: u64,
    ) -> Result<Hash512, MempoolError> {
        self.clean_expired(current_timestamp);
        entry.received_timestamp = current_timestamp;
        self.insert_encrypted_inner(entry, utxo_set, current_height)
    }

    fn insert_encrypted_inner(
        &mut self,
        entry: EncryptedMempoolEntry,
        utxo_set: &UtxoSet,
        current_height: BlockHeight,
    ) -> Result<Hash512, MempoolError> {
        // 1. Rechazar cuotas de descifrado pre-inyectadas sin verificar
        if !entry.decryption_shares.is_empty() {
            return Err(MempoolError::ThresholdError(
                "Una entrada cifrada recién recibida no puede incluir decryption_shares pre-inyectadas"
                    .into(),
            ));
        }

        // 1b. Verificar integridad criptográfica de blind_id y exactitud de size_bytes TOTAL (incluye ownership_proofs)
        let serialized_payload = entry.payload.to_bytes();
        let actual_size = entry.to_bytes().len().max(1);
        let blind_id = entry.blind_id;
        let expected_blind_id = rots_crypto_hash::hash512_with_domain(
            crate::entry::DOMAIN_BLIND_TX,
            &serialized_payload,
        );
        if blind_id != expected_blind_id {
            return Err(MempoolError::ThresholdError(
                "blind_id no coincide con el hash canónico del payload cifrado".into(),
            ));
        }

        if entry.size_bytes != actual_size {
            return Err(MempoolError::FeeRateTooLow {
                fee_rate: 0,
                min_required: self.config.min_fee_rate_per_byte,
            });
        }

        if self.config.max_transactions == 0
            || entry.size_bytes > self.config.max_memory_bytes
            || entry.size_bytes > self.config.max_block_weight_bytes
        {
            return Err(MempoolError::MempoolFull);
        }

        // 2. Evitar duplicados
        if self.encrypted_by_id.contains_key(&blind_id) {
            return Err(MempoolError::TransactionAlreadyExists(blind_id));
        }

        // 3. Pre-chequeos económicos, conflictos, balances y capacidad ANTES de verificar firmas PQC (anti-DoS CPU)
        if entry.declared_spent_outpoints.is_empty() {
            return Err(MempoolError::FeeRateTooLow {
                fee_rate: 0,
                min_required: self.config.min_fee_rate_per_byte,
            });
        }

        if entry.ownership_proofs.len() > entry.declared_spent_outpoints.len() {
            return Err(MempoolError::ThresholdError(
                "ownership_proofs excede el número de declared_spent_outpoints".into(),
            ));
        }

        // Detectar duplicados estructurales O(n) antes de cheques económicos o firmas PQC (VULN-UTXO-08)
        let mut seen_declared_outpoints = HashSet::with_capacity(entry.declared_spent_outpoints.len());
        for outpoint in &entry.declared_spent_outpoints {
            if !seen_declared_outpoints.insert(*outpoint) {
                return Err(MempoolError::UtxoValidationFailed(
                    UtxoError::DoubleSpendAttempt(*outpoint),
                ));
            }
        }

        let max_supported_fee_rate = entry.declared_fee.as_allianz() / (actual_size as u128);
        if entry.fee_rate > max_supported_fee_rate {
            return Err(MempoolError::FeeRateTooLow {
                fee_rate: max_supported_fee_rate,
                min_required: entry.fee_rate,
            });
        }
        if entry.fee_rate < self.config.min_fee_rate_per_byte {
            return Err(MempoolError::FeeRateTooLow {
                fee_rate: entry.fee_rate,
                min_required: self.config.min_fee_rate_per_byte,
            });
        }
        if !self.can_make_room_for_encrypted(entry.size_bytes, entry.fee_rate) {
            return Err(MempoolError::MempoolFull);
        }

        // Verificar conflictos, existencia UTXO, balance y pubkey_hash antes de firmas PQC
        let mut total_declared_balance = Amount::ZERO;
        let mut proofs_to_verify = Vec::with_capacity(entry.declared_spent_outpoints.len());

        for outpoint in &entry.declared_spent_outpoints {
            if let Some(&existing_id) = self.spent_outpoints.get(outpoint) {
                return Err(MempoolError::OutpointConflict {
                    outpoint: Box::new(*outpoint),
                    existing_tx_id: existing_id,
                });
            }

            let utxo = utxo_set
                .get(outpoint)
                .ok_or_else(|| MempoolError::OutpointNotFound(Box::new(*outpoint)))?;

            // AUD7-B04: Madurez Coinbase de 100 bloques siempre obligatoria en mempool cifrada
            if !utxo.is_mature(current_height) {
                return Err(MempoolError::UtxoValidationFailed(
                    UtxoError::CoinbaseImmature {
                        current_height: current_height.as_u64(),
                        created_height: utxo.block_height.as_u64(),
                        required_maturity: rots_utxo::UtxoEntry::COINBASE_MATURITY,
                    },
                ));
            }

            total_declared_balance = total_declared_balance
                .checked_add(utxo.output.amount)
                .map_err(|_| MempoolError::UtxoValidationFailed(UtxoError::InvalidFeeCalculation))?;

            let proof = entry
                .ownership_proofs
                .iter()
                .find(|p| p.outpoint == *outpoint)
                .ok_or_else(|| MempoolError::MissingOwnershipProof(Box::new(*outpoint)))?;

            let pubkey_hash = rots_crypto_hash::hash512(&proof.public_key);
            if pubkey_hash != utxo.output.recipient_pubkey_hash {
                return Err(MempoolError::OwnershipVerificationFailed(Box::new(*outpoint)));
            }
            proofs_to_verify.push((*outpoint, &proof.public_key, &proof.signature));
        }

        if entry.declared_fee > total_declared_balance {
            return Err(MempoolError::UtxoValidationFailed(
                UtxoError::InsufficientFunds {
                    total_inputs: total_declared_balance.as_atomic(),
                    total_outputs: entry.declared_fee.as_atomic(),
                },
            ));
        }

        // 4. Recién superados todos los pre-chequeos O(n), verificar firmas PQC/XMSS de ownership_proofs (AUD9-M12)
        for (outpoint, pk, sig) in proofs_to_verify {
            rots_utxo::TxVerifier::verify_pqc_signature(pk, sig, blind_id.as_bytes())
                .map_err(|_| MempoolError::OwnershipVerificationFailed(Box::new(outpoint)))?;
        }

        // 5. A-05 / R2-A06: Desalojar ÚNICAMENTE entradas cifradas respetando cuota estricta del 25%.
        let max_enc_txs = (self.config.max_transactions / 4).max(1);
        let max_enc_mem = (self.config.max_memory_bytes / 4).max(1);
        let mut enc_mem_bytes: usize = self.encrypted_by_id.values().map(|e| e.size_bytes).sum();
        while self.encrypted_len() >= max_enc_txs
            || enc_mem_bytes.saturating_add(entry.size_bytes) > max_enc_mem
            || self.len() + self.encrypted_len() >= self.config.max_transactions
            || self.current_memory_bytes.saturating_add(entry.size_bytes) > self.config.max_memory_bytes
        {
            if !self.evict_lowest_encrypted_fee(entry.fee_rate) {
                return Err(MempoolError::MempoolFull);
            }
            enc_mem_bytes = self.encrypted_by_id.values().map(|e| e.size_bytes).sum();
        }

        // 7. Reservar outpoints declarados
        for outpoint in &entry.declared_spent_outpoints {
            self.spent_outpoints.insert(*outpoint, blind_id);
        }

        self.current_memory_bytes += entry.size_bytes;
        self.encrypted_by_id.insert(blind_id, entry);

        Ok(blind_id)
    }

    /// Remueve una transacción cifrada por su blind_id liberando los outpoints reservados.
    pub fn remove_encrypted(&mut self, blind_id: &Hash512) -> Option<EncryptedMempoolEntry> {
        if let Some(entry) = self.encrypted_by_id.remove(blind_id) {
            for outpoint in &entry.declared_spent_outpoints {
                self.spent_outpoints.remove(outpoint);
            }
            self.current_memory_bytes = self.current_memory_bytes.saturating_sub(entry.size_bytes);
            Some(entry)
        } else {
            None
        }
    }

    /// Obtiene una referencia a una entrada cifrada en la mempool.
    #[inline]
    pub fn get_encrypted(&self, blind_id: &Hash512) -> Option<&EncryptedMempoolEntry> {
        self.encrypted_by_id.get(blind_id)
    }

    /// Obtiene una referencia mutable a una entrada cifrada en la mempool.
    #[inline]
    pub fn get_encrypted_mut(&mut self, blind_id: &Hash512) -> Option<&mut EncryptedMempoolEntry> {
        self.encrypted_by_id.get_mut(blind_id)
    }

    /// Agrega una cuota de descifrado con prueba DLEQ a una transacción cifrada existente.
    /// Retorna `true` si se alcanzó el umbral requerido para descifrarla.
    pub fn add_decryption_share(
        &mut self,
        blind_id: &Hash512,
        share: DecryptionShare,
        key_set: &ThresholdKeySet,
    ) -> Result<bool, MempoolError> {
        let entry = self
            .encrypted_by_id
            .get_mut(blind_id)
            .ok_or_else(|| MempoolError::ThresholdError(format!("Transacción cifrada {} no encontrada", blind_id)))?;

        let ready = entry.add_share(share, key_set)?;
        Ok(ready)
    }

    /// Intenta descifrar una transacción cifrada acumulada cuando ha alcanzado el umbral.
    pub fn try_decrypt_entry(
        &self,
        blind_id: &Hash512,
        key_set: &ThresholdKeySet,
        pqc_dk: Option<&ml_kem_1024::DecapsKey>,
    ) -> Result<Option<Transaction>, MempoolError> {
        let entry = match self.encrypted_by_id.get(blind_id) {
            Some(e) => e,
            None => return Ok(None),
        };

        if !entry.has_threshold_shares(key_set.threshold) {
            return Ok(None);
        }

        let tx = entry.try_decrypt(key_set, pqc_dk)?;
        Ok(Some(tx))
    }

    /// Descifra y promociona una transacción de la mempool a ciegas a la mempool regular en texto claro (Shard 0).
    pub fn promote_encrypted_to_plain(
        &mut self,
        blind_id: &Hash512,
        utxo_set: &UtxoSet,
        current_height: BlockHeight,
        timestamp: u64,
        key_set: &ThresholdKeySet,
        pqc_dk: Option<&ml_kem_1024::DecapsKey>,
    ) -> Result<Hash512, MempoolError> {
        self.promote_encrypted_to_plain_for_shard(
            blind_id,
            utxo_set,
            current_height,
            timestamp,
            key_set,
            pqc_dk,
            0,
        )
    }

    /// Descifra y promociona una transacción de la mempool a ciegas validando su dominio `shard_id` (R2-M08).
    #[allow(clippy::too_many_arguments)]
    pub fn promote_encrypted_to_plain_for_shard(
        &mut self,
        blind_id: &Hash512,
        utxo_set: &UtxoSet,
        current_height: BlockHeight,
        timestamp: u64,
        key_set: &ThresholdKeySet,
        pqc_dk: Option<&ml_kem_1024::DecapsKey>,
        shard_id: u16,
    ) -> Result<Hash512, MempoolError> {
        let (tx, declared_fee, declared_outpoints) = {
            let entry = self.encrypted_by_id.get(blind_id).ok_or_else(|| {
                MempoolError::ThresholdError(format!("Transacción cifrada {} no encontrada", blind_id))
            })?;
            let has_threshold = entry.has_threshold_shares(key_set.threshold);
            match entry.try_decrypt(key_set, pqc_dk) {
                Ok(tx) => (tx, entry.declared_fee, entry.declared_spent_outpoints.clone()),
                Err(e) => {
                    if has_threshold
                        && !matches!(e, rots_crypto_threshold::ThresholdError::InsufficientShares { .. })
                    {
                        self.remove_encrypted(blind_id);
                    }
                    return Err(e.into());
                }
            }
        };

        let actual_transparent_ops: HashSet<OutPoint> = tx
            .inputs
            .iter()
            .filter(|i| !i.is_confidential() && !i.is_coinbase())
            .map(|i| i.previous_outpoint)
            .collect();
        for declared_op in &declared_outpoints {
            if !actual_transparent_ops.contains(declared_op) {
                self.remove_encrypted(blind_id);
                return Err(MempoolError::ThresholdError(
                    "La transacción descifrada no gasta los outpoints declarados en la entrada cifrada"
                        .into(),
                ));
            }
        }

        let actual_fee = match utxo_set.validate_transaction_for_shard(
            &tx,
            current_height,
            false,
            rots_utxo::ShardId(shard_id),
        ) {
            Ok(fee) => fee,
            Err(e) => {
                if !matches!(e, UtxoError::TransactionLocked { .. }) {
                    self.remove_encrypted(blind_id);
                }
                return Err(e.into());
            }
        };
        if actual_fee < declared_fee {
            self.remove_encrypted(blind_id);
            return Err(MempoolError::FeeRateTooLow {
                fee_rate: actual_fee.as_allianz() / (tx.size_bytes().max(1) as u128),
                min_required: declared_fee.as_allianz() / (tx.size_bytes().max(1) as u128),
            });
        }

        let removed_entry = self.remove_encrypted(blind_id).ok_or_else(|| {
            MempoolError::ThresholdError(format!(
                "Transacción cifrada {} no encontrada",
                blind_id
            ))
        })?;
        match self.insert_for_shard_preverified(
            tx,
            utxo_set,
            current_height,
            timestamp,
            actual_fee,
        ) {
            Ok(tx_id) => Ok(tx_id),
            Err(e) => {
                if matches!(
                    e,
                    MempoolError::MempoolFull | MempoolError::FeeRateTooLow { .. }
                ) {
                    for outpoint in &removed_entry.declared_spent_outpoints {
                        self.spent_outpoints.insert(*outpoint, *blind_id);
                    }
                    self.current_memory_bytes += removed_entry.size_bytes;
                    self.encrypted_by_id.insert(*blind_id, removed_entry);
                }
                Err(e)
            }
        }
    }

    /// Selecciona de forma codiciosa transacciones cifradas ordenadas por tasa de comisión.
    pub fn select_encrypted_transactions(&self, max_weight_bytes: usize) -> Vec<EncryptedMempoolEntry> {
        let mut entries: Vec<&EncryptedMempoolEntry> = self.encrypted_by_id.values().collect();

        entries.sort_by(|a, b| {
            b.fee_rate
                .cmp(&a.fee_rate)
                .then_with(|| a.received_timestamp.cmp(&b.received_timestamp))
                .then_with(|| a.blind_id.as_bytes().cmp(b.blind_id.as_bytes()))
        });

        let mut selected = Vec::new();
        let mut accumulated_bytes: usize = 0;

        for entry in entries {
            if let Some(next_bytes) = accumulated_bytes.checked_add(entry.size_bytes) {
                if next_bytes <= max_weight_bytes {
                    accumulated_bytes = next_bytes;
                    selected.push(entry.clone());
                }
            }
        }

        selected
    }

    /// Cantidad de transacciones cifradas en la mempool a ciegas.
    #[inline]
    pub fn encrypted_len(&self) -> usize {
        self.encrypted_by_id.len()
    }

    /// Iterador sobre todas las entradas cifradas.
    pub fn encrypted_entries(&self) -> impl Iterator<Item = &EncryptedMempoolEntry> {
        self.encrypted_by_id.values()
    }

    /// Limpia y remueve todas las transacciones (claras y cifradas) cuyo tiempo de permanencia
    /// en la mempool haya superado el TTL configurado (`tx_ttl_seconds`).
    ///
    /// Libera los outpoints reservados y disminuye el uso de memoria contabilizado.
    /// Retorna la cantidad total de transacciones expiradas que fueron purgadas.
    pub fn clean_expired(&mut self, current_timestamp: u64) -> usize {
        let ttl = self.config.tx_ttl_seconds;
        let mut expired_plain = Vec::new();

        for (tx_id, entry) in &self.by_id {
            if current_timestamp >= entry.received_timestamp.saturating_add(ttl) {
                expired_plain.push(*tx_id);
            }
        }

        let mut expired_encrypted = Vec::new();
        for (blind_id, entry) in &self.encrypted_by_id {
            if current_timestamp >= entry.received_timestamp.saturating_add(ttl) {
                expired_encrypted.push(*blind_id);
            }
        }

        let mut purged_count = 0;
        for tx_id in expired_plain {
            if self.remove(&tx_id).is_some() {
                purged_count += 1;
            }
        }

        for blind_id in expired_encrypted {
            if self.remove_encrypted(&blind_id).is_some() {
                purged_count += 1;
            }
        }

        purged_count
    }

    /// Comprueba de forma no destructiva si desalojar transacciones con `fee_rate < candidate_fee_rate`
    /// permite alojar `needed_bytes` y 1 nueva entrada dentro de los límites de la mempool.
    fn can_make_room_for(&self, needed_bytes: usize, candidate_fee_rate: u128) -> bool {
        let total_count = self.len() + self.encrypted_len();
        if total_count < self.config.max_transactions
            && self.current_memory_bytes.saturating_add(needed_bytes) <= self.config.max_memory_bytes
        {
            return true;
        }

        let mut evictable_count: usize = 0;
        let mut evictable_bytes: usize = 0;
        for entry in self.by_id.values() {
            if entry.fee_rate < candidate_fee_rate {
                evictable_count += 1;
                evictable_bytes = evictable_bytes.saturating_add(entry.size_bytes);
            }
        }
        for entry in self.encrypted_by_id.values() {
            if entry.fee_rate < candidate_fee_rate {
                evictable_count += 1;
                evictable_bytes = evictable_bytes.saturating_add(entry.size_bytes);
            }
        }

        let remaining_count = total_count.saturating_sub(evictable_count);
        let remaining_bytes = self.current_memory_bytes.saturating_sub(evictable_bytes);

        remaining_count < self.config.max_transactions
            && remaining_bytes.saturating_add(needed_bytes) <= self.config.max_memory_bytes
    }

    /// R2-A06: Comprueba de forma no destructiva si es posible alojar una nueva entrada cifrada
    /// desalojando EXCLUSIVAMENTE entradas de `self.encrypted_by_id` (nunca `self.by_id`)
    /// y respetando tanto los límites globales como la cuota estricta del 25% para entradas cifradas.
    fn can_make_room_for_encrypted(&self, needed_bytes: usize, candidate_fee_rate: u128) -> bool {
        let max_enc_txs = (self.config.max_transactions / 4).max(1);
        let max_enc_mem = (self.config.max_memory_bytes / 4).max(1);
        if needed_bytes > max_enc_mem {
            return false;
        }
        let enc_mem_bytes: usize = self.encrypted_by_id.values().map(|e| e.size_bytes).sum();
        let total_count = self.len() + self.encrypted_len();
        if self.encrypted_len() < max_enc_txs
            && enc_mem_bytes.saturating_add(needed_bytes) <= max_enc_mem
            && total_count < self.config.max_transactions
            && self.current_memory_bytes.saturating_add(needed_bytes) <= self.config.max_memory_bytes
        {
            return true;
        }

        let mut evictable_count: usize = 0;
        let mut evictable_bytes: usize = 0;
        for entry in self.encrypted_by_id.values() {
            if entry.fee_rate < candidate_fee_rate {
                evictable_count += 1;
                evictable_bytes = evictable_bytes.saturating_add(entry.size_bytes);
            }
        }
        let rem_enc_count = self.encrypted_len().saturating_sub(evictable_count);
        let rem_enc_bytes = enc_mem_bytes.saturating_sub(evictable_bytes);
        let rem_total_count = total_count.saturating_sub(evictable_count);
        let rem_total_bytes = self.current_memory_bytes.saturating_sub(evictable_bytes);

        rem_enc_count < max_enc_txs
            && rem_enc_bytes.saturating_add(needed_bytes) <= max_enc_mem
            && rem_total_count < self.config.max_transactions
            && rem_total_bytes.saturating_add(needed_bytes) <= self.config.max_memory_bytes
    }

    /// Intenta desalojar la transacción con menor tasa de comisión de la mempool (entre claras y cifradas),
    /// siempre y cuando la tasa de comisión de la nueva transacción candidata (`candidate_fee_rate`)
    /// sea estrictamente superior.
    ///
    /// Retorna `true` si se logró desalojar una transacción para liberar espacio, o `false`
    /// si no hay transacciones con menor tasa de comisión para desalojar.
    fn evict_lowest_fee(&mut self, candidate_fee_rate: u128) -> bool {
        let min_plain = self
            .by_id
            .iter()
            .min_by(|(id_a, a), (id_b, b)| {
                a.fee_rate
                    .cmp(&b.fee_rate)
                    .then_with(|| id_a.as_bytes().cmp(id_b.as_bytes()))
            })
            .map(|(id, entry)| (*id, entry.fee_rate, false));

        let min_encrypted = self
            .encrypted_by_id
            .iter()
            .min_by(|(id_a, a), (id_b, b)| {
                a.fee_rate
                    .cmp(&b.fee_rate)
                    .then_with(|| id_a.as_bytes().cmp(id_b.as_bytes()))
            })
            .map(|(id, entry)| (*id, entry.fee_rate, true));

        let candidate_to_evict = match (min_plain, min_encrypted) {
            (Some(p), Some(e)) => {
                if (p.1, p.0.as_bytes()) <= (e.1, e.0.as_bytes()) {
                    Some(p)
                } else {
                    Some(e)
                }
            }
            (Some(p), None) => Some(p),
            (None, Some(e)) => Some(e),
            (None, None) => None,
        };

        if let Some((id, lowest_fee, is_encrypted)) = candidate_to_evict {
            if candidate_fee_rate > lowest_fee {
                if is_encrypted {
                    self.remove_encrypted(&id);
                } else {
                    self.remove(&id);
                }
                return true;
            }
        }

        false
    }

    /// A-05: Desaloja únicamente la entrada cifrada con menor tasa de comisión, protegiendo las TXs
    /// transparentes ya verificadas en `self.by_id` contra censura a coste cero con payloads cifrados basura.
    fn evict_lowest_encrypted_fee(&mut self, candidate_fee_rate: u128) -> bool {
        let min_encrypted = self
            .encrypted_by_id
            .iter()
            .min_by(|(id_a, a), (id_b, b)| {
                a.fee_rate
                    .cmp(&b.fee_rate)
                    .then_with(|| id_a.as_bytes().cmp(id_b.as_bytes()))
            })
            .map(|(id, entry)| (*id, entry.fee_rate));

        if let Some((id, lowest_fee)) = min_encrypted {
            if candidate_fee_rate > lowest_fee {
                self.remove_encrypted(&id);
                return true;
            }
        }
        false
    }
}
