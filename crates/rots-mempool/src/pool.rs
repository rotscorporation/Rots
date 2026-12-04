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
            encrypted_by_id: HashMap::new(),
            spent_outpoints: HashMap::new(),
            spent_nullifiers: HashMap::new(),
            spent_leaves: HashMap::new(),
            current_memory_bytes: 0,
        }
    }

    /// Inserta una nueva transacción validando previamente contra el estado UTXO y verificando ausencias de conflicto.
    pub fn insert(
        &mut self,
        tx: Transaction,
        utxo_set: &UtxoSet,
        current_height: BlockHeight,
        timestamp: u64,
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
            total_in
                .checked_sub(total_out)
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

        // 4. Validar criptografía PQC/STARK y balance contra el conjunto UTXO
        let fee = utxo_set.validate_transaction(&tx, current_height)?;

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
        self.by_id.insert(tx_id, entry);

        Ok(tx_id)
    }

    /// Remueve una transacción por su TxId liberando los outpoints y Nullifiers reservados.
    pub fn remove(&mut self, tx_id: &Hash512) -> Option<MempoolEntry> {
        if let Some(entry) = self.by_id.remove(tx_id) {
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

    /// Inserta una transacción cifrada en la mempool a ciegas usando el reloj confiable `current_timestamp`
    /// del nodo (nunca `entry.received_timestamp` controlado por el remitente) para limpiar expiradas.
    pub fn insert_encrypted_at(
        &mut self,
        mut entry: EncryptedMempoolEntry,
        utxo_set: &UtxoSet,
        current_timestamp: u64,
    ) -> Result<Hash512, MempoolError> {
        self.clean_expired(current_timestamp);
        entry.received_timestamp = current_timestamp;
        self.insert_encrypted_inner(entry, utxo_set)
    }

    /// Inserta una transacción cifrada en la mempool a ciegas verificando titularidad de los outpoints (VULN-05)
    /// y ausencias de conflicto. NUNCA usa `entry.received_timestamp` para expirar entradas existentes
    /// (cierra el ataque de vaciado total enviando `received_timestamp = u64::MAX`).
    pub fn insert_encrypted(
        &mut self,
        entry: EncryptedMempoolEntry,
        utxo_set: &UtxoSet,
    ) -> Result<Hash512, MempoolError> {
        self.insert_encrypted_inner(entry, utxo_set)
    }

    fn insert_encrypted_inner(
        &mut self,
        entry: EncryptedMempoolEntry,
        utxo_set: &UtxoSet,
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
        if !self.can_make_room_for(entry.size_bytes, entry.fee_rate) {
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

        // 4. Recién superados todos los pre-chequeos O(n), verificar firmas PQC de ownership_proofs
        for (outpoint, pk, sig) in proofs_to_verify {
            rots_crypto_pqc::verify_pqc_signature(pk, sig, blind_id.as_bytes())
                .map_err(|_| MempoolError::OwnershipVerificationFailed(Box::new(outpoint)))?;
        }

        // 5. Desalojar entradas de menor comisión si es necesario
        while self.len() + self.encrypted_len() >= self.config.max_transactions
            || self.current_memory_bytes.saturating_add(entry.size_bytes) > self.config.max_memory_bytes
        {
            if !self.evict_lowest_fee(entry.fee_rate) {
                return Err(MempoolError::MempoolFull);
            }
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

    /// Descifra y promociona una transacción de la mempool a ciegas a la mempool regular en texto claro,
    /// validándola formalmente contra el estado UTXO actual.
    pub fn promote_encrypted_to_plain(
        &mut self,
        blind_id: &Hash512,
        utxo_set: &UtxoSet,
        current_height: BlockHeight,
        timestamp: u64,
        key_set: &ThresholdKeySet,
        pqc_dk: Option<&ml_kem_1024::DecapsKey>,
    ) -> Result<Hash512, MempoolError> {
        let (tx, declared_fee, declared_outpoints) = {
            let entry = self.encrypted_by_id.get(blind_id).ok_or_else(|| {
                MempoolError::ThresholdError(format!("Transacción cifrada {} no encontrada", blind_id))
            })?;
            let has_threshold = entry.has_threshold_shares(key_set.threshold);
            match entry.try_decrypt(key_set, pqc_dk) {
                Ok(tx) => (tx, entry.declared_fee, entry.declared_spent_outpoints.clone()),
                Err(e) => {
                    // Evitar entradas zombi reteniendo outpoints si ya tenemos quórum y el descifrado falló
                    if has_threshold
                        && !matches!(e, rots_crypto_threshold::ThresholdError::InsufficientShares { .. })
                    {
                        self.remove_encrypted(blind_id);
                    }
                    return Err(e.into());
                }
            }
        };

        // Verificar vinculación estricta entre lo declarado en la mempool a ciegas y la tx real descifrada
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

        let actual_fee = match utxo_set.validate_transaction(&tx, current_height) {
            Ok(fee) => fee,
            Err(e) => {
                // Expulsar entrada cifrada zombi si la tx descifrada es inválida (salvo lock_time futuro)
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

        // Remueve la entrada cifrada liberando sus reservas temporales
        self.remove_encrypted(blind_id);

        // Inserta la transacción descifrada validando sus firmas PQC y estado UTXO
        self.insert(tx, utxo_set, current_height, timestamp)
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
}
