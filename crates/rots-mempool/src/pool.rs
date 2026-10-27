//! Implementación de la Mempool con ordenación por comisiones y resolución de conflictos.

use std::collections::HashMap;
use fips203::ml_kem_1024;
use rots_crypto_hash::Hash512;
use rots_crypto_threshold::decryption::DecryptionShare;
use rots_crypto_threshold::dkg::ThresholdKeySet;
use rots_tx::{OutPoint, Transaction};
use rots_types::BlockHeight;
use rots_utxo::UtxoSet;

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

        // 3. Verificar que ninguna de sus entradas esté ya comprometida por otra transacción en mempool
        for input in &tx.inputs {
            if let Some(&existing_tx_id) = self.spent_outpoints.get(&input.previous_outpoint) {
                return Err(MempoolError::OutpointConflict {
                    outpoint: Box::new(input.previous_outpoint),
                    existing_tx_id,
                });
            }
        }

        // 4. Validar criptografía y balance contra el conjunto UTXO
        let fee = utxo_set.validate_transaction(&tx, current_height)?;

        // 5. Crear entrada y validar tasa mínima de comisión
        let entry = MempoolEntry::new(tx, fee, timestamp);
        if entry.fee_rate < self.config.min_fee_rate_per_byte {
            return Err(MempoolError::FeeRateTooLow {
                fee_rate: entry.fee_rate,
                min_required: self.config.min_fee_rate_per_byte,
            });
        }

        // 6. Verificar límites de capacidad; si está llena, intentar desalojo por comisión
        while self.len() + self.encrypted_len() >= self.config.max_transactions
            || self.current_memory_bytes + entry.size_bytes > self.config.max_memory_bytes
        {
            if !self.evict_lowest_fee(entry.fee_rate) {
                return Err(MempoolError::MempoolFull);
            }
        }

        // 7. Registro de outpoints consumidos
        for outpoint in &entry.spent_outpoints {
            self.spent_outpoints.insert(*outpoint, tx_id);
        }

        self.current_memory_bytes += entry.size_bytes;
        self.by_id.insert(tx_id, entry);

        Ok(tx_id)
    }

    /// Remueve una transacción por su TxId liberando los outpoints reservados.
    pub fn remove(&mut self, tx_id: &Hash512) -> Option<MempoolEntry> {
        if let Some(entry) = self.by_id.remove(tx_id) {
            for outpoint in &entry.spent_outpoints {
                self.spent_outpoints.remove(outpoint);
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
    /// que dependa de outpoints ya consumidos en el bloque finalizado (prevención de fuga de transacciones VULN-08).
    pub fn remove_mined_and_conflicting_transactions(&mut self, block_txs: &[Transaction]) {
        let mut conflicting_ids = std::collections::HashSet::new();

        // 1. Recolectar todos los outpoints gastados por las transacciones del bloque
        for tx in block_txs {
            conflicting_ids.insert(tx.tx_id());

            for input in &tx.inputs {
                if let Some(&conflicting_id) = self.spent_outpoints.get(&input.previous_outpoint) {
                    conflicting_ids.insert(conflicting_id);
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

        // Ordenamos descendentemente por fee_rate, y en caso de empate por menor timestamp (FIFO)
        entries.sort_by(|a, b| {
            b.fee_rate
                .cmp(&a.fee_rate)
                .then_with(|| a.received_timestamp.cmp(&b.received_timestamp))
        });

        let mut selected = Vec::new();
        let mut accumulated_bytes = 0;

        for entry in entries {
            if accumulated_bytes + entry.size_bytes <= max_weight_bytes {
                accumulated_bytes += entry.size_bytes;
                selected.push(entry.transaction.clone());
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

    /// Inserta una transacción cifrada en la mempool a ciegas verificando la titularidad de los outpoints (VULN-05) y ausencias de conflicto.
    pub fn insert_encrypted(
        &mut self,
        entry: EncryptedMempoolEntry,
        utxo_set: &UtxoSet,
    ) -> Result<Hash512, MempoolError> {
        // 1. Limpiar transacciones expiradas según el TTL
        self.clean_expired(entry.received_timestamp);

        let blind_id = entry.blind_id;

        // 2. Evitar duplicados
        if self.encrypted_by_id.contains_key(&blind_id) {
            return Err(MempoolError::TransactionAlreadyExists(blind_id));
        }

        // 3. Verificación estricta de titularidad criptográfica sobre los outpoints declarados (VULN-05)
        for outpoint in &entry.declared_spent_outpoints {
            let utxo = utxo_set
                .get(outpoint)
                .ok_or_else(|| MempoolError::OutpointNotFound(Box::new(*outpoint)))?;

            let proof = entry
                .ownership_proofs
                .iter()
                .find(|p| p.outpoint == *outpoint)
                .ok_or_else(|| MempoolError::MissingOwnershipProof(Box::new(*outpoint)))?;

            let pubkey_hash = rots_crypto_hash::hash512(&proof.public_key);
            if pubkey_hash != utxo.output.recipient_pubkey_hash {
                return Err(MempoolError::OwnershipVerificationFailed(Box::new(*outpoint)));
            }

            rots_crypto_pqc::verify_pqc_signature(
                &proof.public_key,
                &proof.signature,
                blind_id.as_bytes(),
            )
            .map_err(|_| MempoolError::OwnershipVerificationFailed(Box::new(*outpoint)))?;
        }

        // 4. Verificar que ninguno de sus outpoints declarados esté ya en conflicto
        for outpoint in &entry.declared_spent_outpoints {
            if let Some(&existing_id) = self.spent_outpoints.get(outpoint) {
                return Err(MempoolError::OutpointConflict {
                    outpoint: Box::new(*outpoint),
                    existing_tx_id: existing_id,
                });
            }
        }

        // 5. Validar tasa de comisión mínima declarada
        if entry.fee_rate < self.config.min_fee_rate_per_byte {
            return Err(MempoolError::FeeRateTooLow {
                fee_rate: entry.fee_rate,
                min_required: self.config.min_fee_rate_per_byte,
            });
        }

        // 5. Verificar capacidad; si está llena, intentar desalojo por comisión
        while self.len() + self.encrypted_len() >= self.config.max_transactions
            || self.current_memory_bytes + entry.size_bytes > self.config.max_memory_bytes
        {
            if !self.evict_lowest_fee(entry.fee_rate) {
                return Err(MempoolError::MempoolFull);
            }
        }

        // 6. Reservar outpoints declarados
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
        let entry = self
            .encrypted_by_id
            .get(blind_id)
            .ok_or_else(|| MempoolError::ThresholdError(format!("Transacción cifrada {} no encontrada", blind_id)))?;

        let tx = entry.try_decrypt(key_set, pqc_dk)?;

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
        });

        let mut selected = Vec::new();
        let mut accumulated_bytes = 0;

        for entry in entries {
            if accumulated_bytes + entry.size_bytes <= max_weight_bytes {
                accumulated_bytes += entry.size_bytes;
                selected.push(entry.clone());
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
            .min_by_key(|(_, entry)| entry.fee_rate)
            .map(|(id, entry)| (*id, entry.fee_rate, false));

        let min_encrypted = self
            .encrypted_by_id
            .iter()
            .min_by_key(|(_, entry)| entry.fee_rate)
            .map(|(id, entry)| (*id, entry.fee_rate, true));

        let candidate_to_evict = match (min_plain, min_encrypted) {
            (Some(p), Some(e)) => {
                if p.1 <= e.1 {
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
