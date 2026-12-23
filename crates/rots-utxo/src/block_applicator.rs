//! Aplicador atómico de bloques sobre el estado UTXO.

use std::collections::HashMap;
use rots_consensus_types::{CrossShardReceipt, ProvenCrossShardReceipt, ShardId};
use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_zk::{
    BatchSigAir, BatchSigPublicItem, BatchSignatureProof, XmssPublicKey, XmssSignature,
};
use rots_monetary::BlockRewardCalculator;
use rots_tx::{CompactBatchTx, CompactInputRef, CompactRecipient, OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};

use crate::account_index::AccountId;
use crate::error::UtxoError;
use crate::set::UtxoSet;
use crate::shard_partition::shard_of_address;
use crate::verifier::{
    decode_xmss_aggregated_marker, encode_xmss_aggregated_marker, is_xmss_public_key,
};

/// Banda `tx_idx` reservada en `CompactInputRef` para UTXOs acreditados por `incoming_receipts`
/// (coinbase usa `0`, transacciones regulares usan `1..u16::MAX`) (AUD17-M02).
pub const INCOMING_RECEIPT_TX_IDX: u16 = u16::MAX;

/// Registro de mutaciones delta de una transacción aplicada para reversión atómica LIFO (UTX-01).
struct TxDelta {
    spent_entries: Vec<(rots_tx::OutPoint, crate::entry::UtxoEntry)>,
    spent_nullifiers: Vec<rots_crypto_zk::PqcNullifier>,
    spent_leaves: Vec<u64>,
    added_outpoints: Vec<rots_tx::OutPoint>,
}

/// Validador y aplicador transaccional de bloques con garantía de reversión atómica ante fallos.
pub struct BlockApplicator;

impl BlockApplicator {
    /// Valida y aplica atómicamente un bloque completo de transacciones.
    /// Retorna la suma total de comisiones generadas por el bloque.
    pub fn apply_block(
        utxo_set: &mut UtxoSet,
        coinbase_tx: &Transaction,
        transactions: &[Transaction],
        height: BlockHeight,
        total_blocks: BlockHeight,
    ) -> Result<Amount, UtxoError> {
        if coinbase_tx.is_confidential() || coinbase_tx.outputs.iter().any(|o| o.is_confidential()) {
            let initial_commitments_count = utxo_set.commitment_tree().len();
            Self::rollback(utxo_set, &[], initial_commitments_count);
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Coinbase no puede ser confidencial".into(),
            ));
        }
        Self::apply_block_with_recycling(
            utxo_set,
            coinbase_tx,
            transactions,
            height,
            total_blocks,
            Amount::ZERO,
        )
    }

    /// Valida y aplica atómicamente un bloque completo incorporando la cuota de emisión reciclada.
    pub fn apply_block_with_recycling(
        utxo_set: &mut UtxoSet,
        coinbase_tx: &Transaction,
        transactions: &[Transaction],
        height: BlockHeight,
        total_blocks: BlockHeight,
        recycled_portion: Amount,
    ) -> Result<Amount, UtxoError> {
        Self::apply_block_full(
            utxo_set,
            coinbase_tx,
            transactions,
            height,
            total_blocks,
            recycled_portion,
            None,
        )
    }

    /// Agrega todas las entradas firmadas con `Poseidon2-XMSS` de un lote de transacciones en una única
    /// prueba STARK `BatchSignatureProof`, reemplazando cada firma de ~2,4 KB por un marcador de 12 bytes
    /// (Shard 0 / Monolithic).
    pub fn aggregate_xmss_block_transactions(
        transactions: Vec<Transaction>,
    ) -> Result<(Vec<Transaction>, Option<BatchSignatureProof>), UtxoError> {
        Self::aggregate_xmss_block_transactions_for_shard(transactions, ShardId::BEACON)
    }

    /// Agrega todas las entradas firmadas con `Poseidon2-XMSS` de un lote de transacciones vinculando
    /// cada `sighash` al dominio criptográfico de `shard_id` (`tx.sighash_for_shard`).
    pub fn aggregate_xmss_block_transactions_for_shard(
        mut transactions: Vec<Transaction>,
        shard_id: ShardId,
    ) -> Result<(Vec<Transaction>, Option<BatchSignatureProof>), UtxoError> {
        let mut items: Vec<BatchSigPublicItem> = Vec::new();
        let mut sigs: Vec<XmssSignature> = Vec::new();
        let mut locations: Vec<(usize, usize, u32, u32)> = Vec::new();

        for (tx_idx, tx) in transactions.iter().enumerate() {
            if tx.is_coinbase() {
                continue;
            }
            for (in_idx, input) in tx.inputs.iter().enumerate() {
                if !input.is_confidential()
                    && is_xmss_public_key(&input.public_key)
                    && decode_xmss_aggregated_marker(&input.signature).is_none()
                {
                    let pk = XmssPublicKey::from_bytes(&input.public_key)
                        .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))?;
                    let sig = XmssSignature::from_bytes(&input.signature)
                        .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))?;
                    let sighash = tx
                        .sighash_for_shard(in_idx, shard_id.as_u16())
                        .map_err(|e| {
                            UtxoError::SignatureVerificationFailed(format!("Error de sighash: {e}"))
                        })?;
                    let mut msg_hash = [0u8; 32];
                    msg_hash.copy_from_slice(&sighash.as_bytes()[..32]);
                    let leaf_index = sig.leaf_index;
                    let msg_nonce = sig.msg_nonce;
                    items.push(BatchSigPublicItem {
                        public_key: pk,
                        leaf_index,
                        msg_nonce,
                        message_hash: msg_hash,
                    });
                    sigs.push(sig);
                    locations.push((tx_idx, in_idx, leaf_index, msg_nonce));
                }
            }
        }

        if items.is_empty() {
            return Ok((transactions, None));
        }

        let proof = BatchSigAir::prove(items, &sigs)
            .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))?;

        for (tx_idx, in_idx, leaf_index, msg_nonce) in locations {
            transactions[tx_idx].inputs[in_idx].signature =
                encode_xmss_aggregated_marker(leaf_index, msg_nonce).to_vec();
        }

        Ok((transactions, Some(proof)))
    }

    /// Valida y aplica atómicamente un bloque completo con cuota reciclada y verificación opcional
    /// de `BatchSignatureProof` STARK para entradas `Poseidon2-XMSS` agregadas.
    pub fn apply_block_full(
        utxo_set: &mut UtxoSet,
        coinbase_tx: &Transaction,
        transactions: &[Transaction],
        height: BlockHeight,
        total_blocks: BlockHeight,
        recycled_portion: Amount,
        batch_sig_proof: Option<&BatchSignatureProof>,
    ) -> Result<Amount, UtxoError> {
        // 0. Verificar en lote todas las firmas Poseidon2-XMSS agregadas (si existen) ANTES de mutar UTXO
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
                    "Bloque adjunta BatchSignatureProof pero no contiene entradas XMSS agregadas".into(),
                ));
            }
            false
        };

        // Control atómico con reversión por delta LIFO transaccional (VULN-09 / UTX-01)
        let mut applied_deltas: Vec<TxDelta> = Vec::with_capacity(transactions.len());
        let initial_commitments_count = utxo_set.commitment_tree().len();
        let mut total_fees = Amount::ZERO;

        // 1. Verificación estructural de la transacción Coinbase
        if !coinbase_tx.is_coinbase() {
            Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
            return Err(UtxoError::InvalidBlockCoinbaseRule);
        }

        if coinbase_tx.lock_time != height {
            Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
            return Err(UtxoError::InvalidBlockCoinbaseRule);
        }

        // VULN-UTXO-01 / C-04: Prohibir cualquier campo ZK/PQC en Coinbase (permite amount == 0 en Génesis/post-emisión)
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
            Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Coinbase no puede ser confidencial ni portar campos PQC/ZK".into(),
            ));
        }

        // 2. Aplicamos secuencialmente cada transacción regular acumulando comisiones
        for tx in transactions {
            if tx.is_coinbase() {
                Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                return Err(UtxoError::InvalidBlockCoinbaseRule);
            }

            // Guardamos respaldo de las entradas que tx consumirá
            let mut tx_spent_entries = Vec::with_capacity(tx.inputs.len());
            let mut tx_spent_nullifiers = Vec::new();
            let mut tx_spent_leaves = Vec::new();
            for input in &tx.inputs {
                if input.is_confidential() {
                    if let Some(ref nullifier) = input.nullifier {
                        tx_spent_nullifiers.push(*nullifier);
                    }
                    if let Some(ref branch) = input.merkle_branch {
                        tx_spent_leaves.push(branch.leaf_index);
                    }
                } else if let Some(entry) = utxo_set.get(&input.previous_outpoint) {
                    tx_spent_entries.push((input.previous_outpoint, entry.clone()));
                }
            }

            let fee = match utxo_set.apply_transaction_with_batch(tx, height, batch_sig_verified) {
                Ok(f) => f,
                Err(e) => {
                    // UTX-01: Si tx falla, NO se encola en applied_deltas.
                    // Esto previene que un nullifier histórico ya gastado sea desmarcado en el rollback.
                    Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                    return Err(e);
                }
            };

            let tx_id = tx.tx_id();
            let mut tx_added_outpoints = Vec::with_capacity(tx.outputs.len());
            for (index, output) in tx.outputs.iter().enumerate() {
                if !output.recipient_pubkey_hash.is_zero() || output.is_confidential() {
                    tx_added_outpoints.push(rots_tx::OutPoint::new(tx_id, index as u32));
                }
            }

            applied_deltas.push(TxDelta {
                spent_entries: tx_spent_entries,
                spent_nullifiers: tx_spent_nullifiers,
                spent_leaves: tx_spent_leaves,
                added_outpoints: tx_added_outpoints,
            });

            total_fees = match total_fees.checked_add(fee) {
                Ok(f) => f,
                Err(_) => {
                    Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                    return Err(UtxoError::InvalidFeeCalculation);
                }
            };
        }

        // 3. Verificación de emisión y subsidio Coinbase sin Look-Ahead Bias
        let subsidy = match BlockRewardCalculator::block_reward_with_recycling(height, total_blocks, recycled_portion) {
            Ok(s) => s,
            Err(e) => {
                Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                return Err(UtxoError::MonetaryError(e.to_string()));
            }
        };

        let allowed_coinbase = match subsidy.checked_add(total_fees) {
            Ok(a) => a,
            Err(_) => {
                Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                return Err(UtxoError::InvalidFeeCalculation);
            }
        };

        let claimed_coinbase = match coinbase_tx.total_output_amount() {
            Ok(c) => c,
            Err(_) => {
                Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                return Err(UtxoError::InvalidFeeCalculation);
            }
        };

        if claimed_coinbase > allowed_coinbase {
            Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
            return Err(UtxoError::InvalidCoinbaseSubsidy {
                claimed: claimed_coinbase.as_atomic(),
                allowed: allowed_coinbase.as_atomic(),
            });
        }

        // 4. Aplicar la transacción Coinbase
        if coinbase_tx.is_confidential() || coinbase_tx.outputs.iter().any(|o| o.is_confidential()) {
            Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Coinbase no puede ser confidencial".into(),
            ));
        }
        utxo_set.apply_coinbase(coinbase_tx, height);

        // 5. Actualizar determinísticamente el registro de índices numéricos (`AccountIndexRegistry`)
        //    sólo tras el éxito atómico del bloque (ordenado por altura y posición en bloque).
        Self::update_account_index_for_block(utxo_set, coinbase_tx, transactions, height);

        Ok(total_fees)
    }

    /// Valida y aplica atómicamente un bloque en modo Sharded (`shard_id`, `active_shards`):
    /// - Acredita atómicamente `incoming_receipts` en `utxo_set` (marcando `consumed_receipts`).
    /// - Aplica las transacciones regulares emitiendo `CrossShardReceipt` para salidas hacia otros shards.
    /// - Valida y aplica la Coinbase (en shards secundarios `shard_id > 0` el subsidio de emisión es 0,
    ///   solo se cobran las comisiones del shard para mantener la política monetaria global exacta).
    /// - Ante cualquier error, revierte tanto TXs como recibos entrantes en orden LIFO.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_block_for_shard(
        utxo_set: &mut UtxoSet,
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
            let fees = Self::apply_block_full(
                utxo_set,
                coinbase_tx,
                transactions,
                height,
                total_blocks,
                recycled_portion,
                batch_sig_proof,
            )?;
            return Ok((fees, Vec::new()));
        }

        // 0. Verificar BatchSignatureProof si hay firmas XMSS agregadas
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
                    "Bloque adjunta BatchSignatureProof pero no contiene entradas XMSS agregadas".into(),
                ));
            }
            false
        };

        // 1. Acreditar recibos entrantes cross-shard con seguimiento para rollback atómico
        let mut applied_receipts: Vec<(Hash512, OutPoint)> = Vec::with_capacity(incoming_receipts.len());
        let rollback_receipts = |utxo: &mut UtxoSet, list: &[(Hash512, OutPoint)]| {
            for (rid, op) in list.iter().rev() {
                utxo.remove(op);
                utxo.unmark_receipt_consumed(rid);
            }
        };

        for proven in incoming_receipts {
            let receipt = &proven.receipt;
            let expected_root = anchored_roots
                .get(&(receipt.source_shard, receipt.source_height))
                .ok_or_else(|| {
                    rollback_receipts(utxo_set, &applied_receipts);
                    UtxoError::SignatureVerificationFailed(format!(
                        "CrossShardReceipt de ({}, h={}) sin outgoing_receipts_root anclado",
                        receipt.source_shard, receipt.source_height
                    ))
                })?;
            if !proven.verify_against_root(expected_root) {
                rollback_receipts(utxo_set, &applied_receipts);
                return Err(UtxoError::SignatureVerificationFailed(format!(
                    "MerkleProof inválida para CrossShardReceipt de ({}, h={})",
                    receipt.source_shard, receipt.source_height
                )));
            }
            let rid = receipt.receipt_id();
            match utxo_set.apply_incoming_receipt(receipt, shard_id, active_shards, height) {
                Ok(op) => applied_receipts.push((rid, op)),
                Err(e) => {
                    rollback_receipts(utxo_set, &applied_receipts);
                    return Err(e);
                }
            }
        }

        // 2. Validar estructura básica de Coinbase
        let mut applied_deltas: Vec<TxDelta> = Vec::with_capacity(transactions.len());
        let initial_commitments_count = utxo_set.commitment_tree().len();
        let mut total_fees = Amount::ZERO;
        let mut outgoing_receipts: Vec<CrossShardReceipt> = Vec::new();

        if !coinbase_tx.is_coinbase() || coinbase_tx.lock_time != height {
            rollback_receipts(utxo_set, &applied_receipts);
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
            rollback_receipts(utxo_set, &applied_receipts);
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Coinbase no puede ser confidencial ni portar campos PQC/ZK".into(),
            ));
        }

        // 3. Aplicar transacciones regulares del shard
        for tx in transactions {
            if tx.is_coinbase() {
                Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                rollback_receipts(utxo_set, &applied_receipts);
                return Err(UtxoError::InvalidBlockCoinbaseRule);
            }

            let mut tx_spent_entries = Vec::with_capacity(tx.inputs.len());
            let mut tx_spent_nullifiers = Vec::new();
            let mut tx_spent_leaves = Vec::new();
            for input in &tx.inputs {
                if input.is_confidential() {
                    if let Some(ref nullifier) = input.nullifier {
                        tx_spent_nullifiers.push(*nullifier);
                    }
                    if let Some(ref branch) = input.merkle_branch {
                        tx_spent_leaves.push(branch.leaf_index);
                    }
                } else if let Some(entry) = utxo_set.get(&input.previous_outpoint) {
                    tx_spent_entries.push((input.previous_outpoint, entry.clone()));
                }
            }

            let (fee, mut tx_receipts) = match utxo_set.apply_transaction_for_shard(
                tx,
                height,
                batch_sig_verified,
                shard_id,
                active_shards,
            ) {
                Ok(res) => res,
                Err(e) => {
                    Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                    rollback_receipts(utxo_set, &applied_receipts);
                    return Err(e);
                }
            };

            let tx_id = tx.tx_id();
            let mut tx_added_outpoints = Vec::with_capacity(tx.outputs.len());
            for (index, output) in tx.outputs.iter().enumerate() {
                // R2-A05: Incluir salidas Pedersen clásicas de Shard 0 en tx_added_outpoints para rollback completo
                if (!output.recipient_pubkey_hash.is_zero() || output.is_confidential())
                    && (output.is_confidential()
                        || shard_of_address(&output.recipient_pubkey_hash, active_shards)
                            == shard_id)
                {
                    tx_added_outpoints.push(OutPoint::new(tx_id, index as u32));
                }
            }

            applied_deltas.push(TxDelta {
                spent_entries: tx_spent_entries,
                spent_nullifiers: tx_spent_nullifiers,
                spent_leaves: tx_spent_leaves,
                added_outpoints: tx_added_outpoints,
            });
            outgoing_receipts.append(&mut tx_receipts);

            total_fees = match total_fees.checked_add(fee) {
                Ok(f) => f,
                Err(_) => {
                    Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                    rollback_receipts(utxo_set, &applied_receipts);
                    return Err(UtxoError::InvalidFeeCalculation);
                }
            };
        }

        // 4. Subsidio: solo Shard 0 emite subsidio de bloque; shards secundarios cobran solo comisiones
        let subsidy = if shard_id.is_beacon() {
            match BlockRewardCalculator::block_reward_with_recycling(
                height,
                total_blocks,
                recycled_portion,
            ) {
                Ok(s) => s,
                Err(e) => {
                    Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                    rollback_receipts(utxo_set, &applied_receipts);
                    return Err(UtxoError::MonetaryError(e.to_string()));
                }
            }
        } else {
            Amount::ZERO
        };

        let allowed_coinbase = match subsidy.checked_add(total_fees) {
            Ok(a) => a,
            Err(_) => {
                Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                rollback_receipts(utxo_set, &applied_receipts);
                return Err(UtxoError::InvalidFeeCalculation);
            }
        };

        let claimed_coinbase = match coinbase_tx.total_output_amount() {
            Ok(c) => c,
            Err(_) => {
                Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
                rollback_receipts(utxo_set, &applied_receipts);
                return Err(UtxoError::InvalidFeeCalculation);
            }
        };

        if claimed_coinbase > allowed_coinbase {
            Self::rollback(utxo_set, &applied_deltas, initial_commitments_count);
            rollback_receipts(utxo_set, &applied_receipts);
            return Err(UtxoError::InvalidCoinbaseSubsidy {
                claimed: claimed_coinbase.as_atomic(),
                allowed: allowed_coinbase.as_atomic(),
            });
        }

        // 5. Aplicar Coinbase (AUD16-C01: salidas hacia otro shard se emiten como recibo cross-shard
        // preservando `is_coinbase: true` para mantener COINBASE_MATURITY en el shard destino).
        let cb_id = coinbase_tx.tx_id();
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
                utxo_set.insert(
                    OutPoint::new(cb_id, index as u32),
                    crate::entry::UtxoEntry::new_coinbase(output.clone(), height),
                );
            }
        }

        // 6. Actualizar AccountIndexRegistry con `shard_id` en `CompactInputRef`
        Self::update_account_index_for_shard_block(
            utxo_set,
            coinbase_tx,
            transactions,
            incoming_receipts,
            height,
            shard_id,
            active_shards,
        );

        Ok((total_fees, outgoing_receipts))
    }

    /// Actualiza `AccountIndexRegistry` para un bloque de shard (usando `CompactInputRef::new_in_shard`).
    pub fn update_account_index_for_shard_block(
        utxo_set: &mut UtxoSet,
        coinbase_tx: &Transaction,
        transactions: &[Transaction],
        incoming_receipts: &[ProvenCrossShardReceipt],
        height: BlockHeight,
        shard_id: ShardId,
        active_shards: u16,
    ) {
        let h_u32 = height.as_u64() as u32;
        let sid_u8 = shard_id.as_u16() as u8;
        let idx = utxo_set.account_index_mut();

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
                    if tx_idx < INCOMING_RECEIPT_TX_IDX as usize && out_idx <= u8::MAX as usize {
                        idx.register_utxo(
                            CompactInputRef::new_in_shard(sid_u8, h_u32, tx_idx as u16, out_idx as u8),
                            OutPoint::new(tx_id, out_idx as u32),
                        );
                    }
                }
            }
        }

        // Registrar direcciones y UTXOs acreditados por recibos cross-shard entrantes (AUD17-M02)
        for (rc_idx, proven) in incoming_receipts.iter().enumerate() {
            if !proven.receipt.recipient.is_zero() {
                idx.register_address(proven.receipt.recipient);
                if !proven.receipt.is_unbond_request && rc_idx <= u8::MAX as usize {
                    let rid = proven.receipt.receipt_id();
                    idx.register_utxo(
                        CompactInputRef::new_in_shard(
                            sid_u8,
                            h_u32,
                            INCOMING_RECEIPT_TX_IDX,
                            rc_idx as u8,
                        ),
                        OutPoint::new(rid, proven.receipt.output_index),
                    );
                }
            }
        }
    }

    /// Actualiza el registro determinista de cuentas (`AccountId`) y posiciones UTXO (`CompactInputRef`)
    /// para un bloque ya validado y aplicado sobre `utxo_set`.
    pub fn update_account_index_for_block(
        utxo_set: &mut UtxoSet,
        coinbase_tx: &Transaction,
        transactions: &[Transaction],
        height: BlockHeight,
    ) {
        let h_u32 = height.as_u64() as u32;
        let idx = utxo_set.account_index_mut();

        // Coinbase ocupa tx_idx = 0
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

        // Transacciones regulares ocupan tx_idx = 1..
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

    /// Comprime una transacción XMSS agregada (1 entrada, 1 o 2 salidas) a `CompactBatchTx` (~35–85 B)
    /// usando el registro determinista de cuentas y posiciones UTXO del estado actual.
    pub fn compress_to_compact_batch_tx(
        tx: &Transaction,
        utxo_set: &UtxoSet,
    ) -> Result<CompactBatchTx, UtxoError> {
        if tx.inputs.len() != 1 || tx.outputs.is_empty() || tx.outputs.len() > 2 {
            return Err(UtxoError::SignatureVerificationFailed(
                "CompactBatchTx soporta transacciones XMSS de 1 entrada y 1..=2 salidas".into(),
            ));
        }
        let input = &tx.inputs[0];
        let (leaf_index, msg_nonce) = decode_xmss_aggregated_marker(&input.signature)
            .ok_or_else(|| {
                UtxoError::SignatureVerificationFailed(
                    "CompactBatchTx requiere firma XMSS agregada".into(),
                )
            })?;

        let idx = utxo_set.account_index();
        let input_ref = idx
            .lookup_utxo_position(&input.previous_outpoint)
            .ok_or_else(|| {
                UtxoError::SignatureVerificationFailed(
                    "OutPoint de entrada no indexado en AccountIndexRegistry".into(),
                )
            })?;
        let utxo_entry = utxo_set.get(&input.previous_outpoint).ok_or_else(|| {
            UtxoError::SignatureVerificationFailed("UTXO de entrada inexistente".into())
        })?;

        let sender_addr = hash512(&input.public_key);
        let sender_id = idx.lookup_account_id(&sender_addr).ok_or_else(|| {
            UtxoError::SignatureVerificationFailed(
                "Cuenta emisora XMSS no registrada en AccountIndexRegistry".into(),
            )
        })?;
        if idx.resolve_xmss_pubkey(sender_id).is_none() {
            return Err(UtxoError::SignatureVerificationFailed(
                "Clave pública XMSS del emisor aún no registrada en AccountIndexRegistry".into(),
            ));
        }

        let primary_out = &tx.outputs[0];
        let recipient = match idx.lookup_account_id(&primary_out.recipient_pubkey_hash) {
            Some(rid) => CompactRecipient::AccountId(rid.0),
            None => CompactRecipient::FullAddress(primary_out.recipient_pubkey_hash),
        };

        let amount = primary_out.amount.as_atomic();
        let input_amount = utxo_entry.output.amount.as_atomic();
        let (has_change, fee) = if tx.outputs.len() == 2 {
            let change_out = &tx.outputs[1];
            if change_out.recipient_pubkey_hash != sender_addr {
                return Err(UtxoError::SignatureVerificationFailed(
                    "La 2ª salida de CompactBatchTx debe ser cambio al emisor".into(),
                ));
            }
            let total_out = amount
                .checked_add(change_out.amount.as_atomic())
                .ok_or(UtxoError::InvalidFeeCalculation)?;
            let f = input_amount
                .checked_sub(total_out)
                .ok_or(UtxoError::InvalidFeeCalculation)?;
            (true, f)
        } else {
            let f = input_amount
                .checked_sub(amount)
                .ok_or(UtxoError::InvalidFeeCalculation)?;
            (false, f)
        };

        Ok(CompactBatchTx {
            input_ref,
            sender_account_id: sender_id.0,
            leaf_index,
            msg_nonce,
            recipient,
            amount,
            fee,
            has_change,
            lock_time: tx.lock_time.as_u64(),
        })
    }

    /// Resuelve una `CompactBatchTx` contra el estado `utxo_set` reconstruyendo la `Transaction`
    /// canónica exacta (mismo `OutPoint`, misma `XmssPublicKey`, mismo `tx_id` y mismo `sighash`).
    pub fn resolve_compact_batch_tx(
        compact: &CompactBatchTx,
        utxo_set: &UtxoSet,
    ) -> Result<Transaction, UtxoError> {
        let idx = utxo_set.account_index();
        let prev_outpoint = idx.resolve_outpoint(compact.input_ref).ok_or_else(|| {
            UtxoError::SignatureVerificationFailed(format!(
                "CompactInputRef {:?} no encontrado en AccountIndexRegistry",
                compact.input_ref
            ))
        })?;
        let utxo_entry = utxo_set.get(&prev_outpoint).ok_or_else(|| {
            UtxoError::SignatureVerificationFailed("UTXO resuelto no existe en UtxoSet".into())
        })?;

        let sender_id = AccountId(compact.sender_account_id);
        let sender_pk = idx
            .resolve_xmss_pubkey(sender_id)
            .ok_or_else(|| {
                UtxoError::SignatureVerificationFailed(format!(
                    "sender_account_id {} sin XmssPublicKey registrada",
                    compact.sender_account_id
                ))
            })?
            .to_vec();
        let sender_addr = idx.resolve_account_address(sender_id).ok_or_else(|| {
            UtxoError::SignatureVerificationFailed("sender_account_id sin dirección".into())
        })?;

        let recipient_addr = match compact.recipient {
            CompactRecipient::AccountId(rid) => {
                idx.resolve_account_address(AccountId(rid)).ok_or_else(|| {
                    UtxoError::SignatureVerificationFailed(format!(
                        "recipient_account_id {rid} no registrado"
                    ))
                })?
            }
            CompactRecipient::FullAddress(h) => h,
        };

        let mut outputs = Vec::with_capacity(if compact.has_change { 2 } else { 1 });
        outputs.push(TxOutput::new(Amount::from_atomic(compact.amount), recipient_addr));
        if compact.has_change {
            let spent_and_fee = compact
                .amount
                .checked_add(compact.fee)
                .ok_or(UtxoError::InvalidFeeCalculation)?;
            let change = utxo_entry
                .output
                .amount
                .as_atomic()
                .checked_sub(spent_and_fee)
                .ok_or(UtxoError::InvalidFeeCalculation)?;
            outputs.push(TxOutput::new(Amount::from_atomic(change), sender_addr));
        } else {
            let expected_input = compact
                .amount
                .checked_add(compact.fee)
                .ok_or(UtxoError::InvalidFeeCalculation)?;
            if expected_input != utxo_entry.output.amount.as_atomic() {
                return Err(UtxoError::InvalidFeeCalculation);
            }
        }

        let input = TxInput::new(
            prev_outpoint,
            encode_xmss_aggregated_marker(compact.leaf_index, compact.msg_nonce).to_vec(),
            sender_pk,
        );

        Transaction::new(1, vec![input], outputs, BlockHeight::new(compact.lock_time))
            .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))
    }

    /// Resuelve un bloque de transacciones compactas `CompactBatchTx` a `Transaction` canónicas,
    /// verifica `BatchSigAir::verify` sobre los `sighash` reconstruidos y aplica el bloque atómicamente.
    pub fn apply_compact_batch_block(
        utxo_set: &mut UtxoSet,
        coinbase_tx: &Transaction,
        compact_txs: &[CompactBatchTx],
        height: BlockHeight,
        total_blocks: BlockHeight,
        recycled_portion: Amount,
        batch_sig_proof: Option<&BatchSignatureProof>,
    ) -> Result<Amount, UtxoError> {
        let mut resolved_txs = Vec::with_capacity(compact_txs.len());
        for ctx in compact_txs {
            resolved_txs.push(Self::resolve_compact_batch_tx(ctx, utxo_set)?);
        }
        Self::apply_block_full(
            utxo_set,
            coinbase_tx,
            &resolved_txs,
            height,
            total_blocks,
            recycled_portion,
            batch_sig_proof,
        )
    }

    /// Revierte de forma atómica todas las mutaciones realizadas sobre el conjunto UTXO
    /// en orden estrictamente inverso (LIFO).
    ///
    /// Esto previene matemáticamente:
    /// 1. Desmarcado accidental de nullifiers históricos en transacciones fallidas (UTX-01).
    /// 2. Resurrección de UTXOs intra-bloque creados y gastados dentro del mismo bloque (UTX-01).
    fn rollback(
        utxo_set: &mut UtxoSet,
        applied_deltas: &[TxDelta],
        initial_commitments_count: u64,
    ) {
        for delta in applied_deltas.iter().rev() {
            for outpoint in &delta.added_outpoints {
                utxo_set.remove(outpoint);
            }
            for (outpoint, entry) in &delta.spent_entries {
                utxo_set.insert(*outpoint, entry.clone());
            }
            for nullifier in &delta.spent_nullifiers {
                utxo_set.nullifier_set_mut().unmark_spent(nullifier);
            }
            for leaf_idx in &delta.spent_leaves {
                utxo_set.unmark_leaf_spent(*leaf_idx);
            }
        }
        utxo_set.commitment_tree_mut().rollback_to(initial_commitments_count);
        utxo_set.rollback_leaf_commitments(initial_commitments_count as usize);
    }

    /// Simula la ejecución secuencial de un conjunto de transacciones sobre una copia del estado UTXO
    /// y calcula la suma total exacta de comisiones recolectadas.
    pub fn compute_block_fees(
        utxo_set: &UtxoSet,
        transactions: &[Transaction],
        height: BlockHeight,
    ) -> Result<Amount, UtxoError> {
        let mut sim_set = utxo_set.clone();
        let mut total_fees = Amount::ZERO;

        for tx in transactions {
            if tx.is_coinbase() {
                return Err(UtxoError::InvalidBlockCoinbaseRule);
            }
            let fee = sim_set.apply_transaction(tx, height)?;
            total_fees = total_fees
                .checked_add(fee)
                .map_err(|_| UtxoError::InvalidFeeCalculation)?;
        }

        Ok(total_fees)
    }
}

#[cfg(test)]
mod shard_security_tests {
    use super::*;
    use crate::entry::UtxoEntry;
    use rots_crypto_hash::MerkleProof;
    use rots_crypto_pqc::{MlDsa87KeyPair, PqcSignature};
    use rots_crypto_zk::{XmssKeyPair, XmssSecretState};
    use rots_tx::CoinbaseBuilder;

    fn make_mldsa_in_shard(target: u16, active_shards: u16) -> (MlDsa87KeyPair, Hash512) {
        loop {
            let kp = MlDsa87KeyPair::generate().unwrap();
            let addr = hash512(kp.public_key().as_bytes());
            if shard_of_address(&addr, active_shards) == ShardId(target) {
                return (kp, addr);
            }
        }
    }

    fn make_xmss_in_shard(target: u16, active_shards: u16) -> (XmssKeyPair, Hash512) {
        for seed_byte in 1u8..=255 {
            let mut master_seed = [0u8; 32];
            master_seed[0] = seed_byte;
            master_seed[8] = 0x5A;
            let mut pub_seed = [0u8; 16];
            pub_seed[0] = seed_byte;
            let state = XmssSecretState {
                master_seed,
                pub_seed,
                height: 3,
                next_index: 0,
            };
            let kp = XmssKeyPair::from_secret_state(&state).unwrap();
            let addr = hash512(&kp.public_key().to_bytes());
            if shard_of_address(&addr, active_shards) == ShardId(target) {
                return (kp, addr);
            }
        }
        panic!("No se encontró clave XMSS para shard {target}");
    }

    #[test]
    fn test_tx_cross_shard_replay_rejected_individual_and_batch_sig() {
        let active_shards = 4u16;
        // 1. Firma individual (ML-DSA-87) firmada para ShardId(1)
        let (kp, addr) = make_mldsa_in_shard(1, active_shards);
        let op = OutPoint::new(Hash512::from_bytes([0x11; 64]), 0);
        let mut utxo = UtxoSet::new();
        utxo.insert(
            op,
            UtxoEntry::new_regular(TxOutput::new(Amount::from_atomic(10_000), addr), BlockHeight::new(1)),
        );

        let mut tx = Transaction::new(
            1,
            vec![TxInput::new(op, Vec::new(), kp.public_key().as_bytes().to_vec())],
            vec![TxOutput::new(Amount::from_atomic(9_000), addr)],
            BlockHeight::new(1),
        )
        .unwrap();
        let sh1 = tx.sighash_for_shard(0, 1).unwrap();
        tx.inputs[0].signature = kp.sign(sh1.as_bytes()).unwrap().to_bytes();

        // Debe pasar en ShardId(1) y ser rechazada en ShardId(0) y ShardId(2)
        assert!(utxo
            .validate_transaction_for_shard(&tx, BlockHeight::new(2), false, ShardId(1))
            .is_ok());
        assert!(utxo
            .validate_transaction_for_shard(&tx, BlockHeight::new(2), false, ShardId(0))
            .is_err());
        assert!(utxo
            .validate_transaction_for_shard(&tx, BlockHeight::new(2), false, ShardId(2))
            .is_err());

        // 2. Firma agregada XMSS (BatchSignatureProof) firmada para ShardId(1)
        let (mut xkp, xaddr) = make_xmss_in_shard(1, active_shards);
        let xop = OutPoint::new(Hash512::from_bytes([0x22; 64]), 0);
        let mut utxo_x = UtxoSet::new();
        utxo_x.insert(
            xop,
            UtxoEntry::new_regular(TxOutput::new(Amount::from_atomic(10_000), xaddr), BlockHeight::new(1)),
        );

        let mut xtx = Transaction::new(
            1,
            vec![TxInput::new(xop, Vec::new(), xkp.public_key().to_bytes().to_vec())],
            vec![TxOutput::new(Amount::from_atomic(9_000), xaddr)],
            BlockHeight::new(1),
        )
        .unwrap();
        let xsh1 = xtx.sighash_for_shard(0, 1).unwrap();
        let mut msg32 = [0u8; 32];
        msg32.copy_from_slice(&xsh1.as_bytes()[..32]);
        let xsig = xkp.sign(&msg32).unwrap();
        xtx.inputs[0].signature = xsig.to_bytes();

        let (agg_txs, batch_proof) =
            BlockApplicator::aggregate_xmss_block_transactions_for_shard(vec![xtx], ShardId(1))
                .expect("agregar XMSS para Shard 1");
        assert!(batch_proof.is_some());

        let cb = CoinbaseBuilder::build(
            BlockHeight::new(2),
            Amount::from_atomic(1_000),
            xaddr,
            b"cb_s1",
        )
        .unwrap();
        let anchored = HashMap::new();

        // Rechazada en Shard 0 y Shard 2 por fallo de BatchSigAir (sighash_for_shard distinto)
        let mut utxo_s0 = utxo_x.clone();
        assert!(BlockApplicator::apply_block_for_shard(
            &mut utxo_s0,
            &cb,
            &agg_txs,
            &[],
            BlockHeight::new(2),
            BlockHeight::new(100_000),
            Amount::ZERO,
            batch_proof.as_ref(),
            ShardId(0),
            active_shards,
            &anchored,
        )
        .is_err());

        let mut utxo_s2 = utxo_x.clone();
        assert!(BlockApplicator::apply_block_for_shard(
            &mut utxo_s2,
            &cb,
            &agg_txs,
            &[],
            BlockHeight::new(2),
            BlockHeight::new(100_000),
            Amount::ZERO,
            batch_proof.as_ref(),
            ShardId(2),
            active_shards,
            &anchored,
        )
        .is_err());

        // Aceptada en Shard 1
        BlockApplicator::apply_block_for_shard(
            &mut utxo_x,
            &cb,
            &agg_txs,
            &[],
            BlockHeight::new(2),
            BlockHeight::new(100_000),
            Amount::ZERO,
            batch_proof.as_ref(),
            ShardId(1),
            active_shards,
            &anchored,
        )
        .expect("BatchSignatureProof válido en Shard 1");
    }

    #[test]
    fn test_forged_receipt_and_wrong_recipient_shard_rejected() {
        let active_shards = 2u16;
        let mut addr_s0 = [0u8; 64];
        addr_s0[0] = 0;
        let addr_s0 = Hash512::from_bytes(addr_s0);

        let mut addr_s1 = [0u8; 64];
        addr_s1[0] = 1;
        let addr_s1 = Hash512::from_bytes(addr_s1);

        let valid_receipt = CrossShardReceipt {
            source_shard: ShardId(0),
            dest_shard: ShardId(1),
            source_height: BlockHeight::new(5),
            source_tx_id: Hash512::from_bytes([0x33; 64]),
            output_index: 0,
            recipient: addr_s1,
            amount: Amount::from_atomic(5_000),
            is_coinbase: false,
            is_unbond_request: false,
        };
        let (root, proven_valid) =
            CrossShardReceipt::prove_receipts_batch(&[valid_receipt.clone()]).unwrap();

        let cb = CoinbaseBuilder::build(
            BlockHeight::new(6),
            Amount::ZERO,
            addr_s1,
            b"cb_s1",
        )
        .unwrap();

        // 1. Recibo fabricado sin raíz anclada -> rechazado (C-03)
        let mut utxo = UtxoSet::new();
        let empty_roots = HashMap::new();
        assert!(BlockApplicator::apply_block_for_shard(
            &mut utxo,
            &cb,
            &[],
            &proven_valid,
            BlockHeight::new(6),
            BlockHeight::new(100_000),
            Amount::ZERO,
            None,
            ShardId(1),
            active_shards,
            &empty_roots,
        )
        .is_err());

        // 2. Recibo con raíz anclada pero MerkleProof falsa -> rechazado (C-03)
        let mut anchored = HashMap::new();
        anchored.insert((ShardId(0), BlockHeight::new(5)), root);
        let forged_proven = ProvenCrossShardReceipt {
            receipt: CrossShardReceipt {
                amount: Amount::from_atomic(999_999),
                ..valid_receipt.clone()
            },
            merkle_proof: MerkleProof::new(0, 1, Vec::new()),
        };
        assert!(BlockApplicator::apply_block_for_shard(
            &mut utxo,
            &cb,
            &[],
            &[forged_proven],
            BlockHeight::new(6),
            BlockHeight::new(100_000),
            Amount::ZERO,
            None,
            ShardId(1),
            active_shards,
            &anchored,
        )
        .is_err());

        // 3. Recibo cuyo recipient pertenece a Shard 0 aunque dest_shard diga Shard 1 -> rechazado (M-04)
        let wrong_recipient = CrossShardReceipt {
            source_shard: ShardId(0),
            dest_shard: ShardId(1),
            source_height: BlockHeight::new(5),
            source_tx_id: Hash512::from_bytes([0x44; 64]),
            output_index: 0,
            recipient: addr_s0,
            amount: Amount::from_atomic(1_000),
            is_coinbase: false,
            is_unbond_request: false,
        };
        let (bad_root, proven_wrong_recip) =
            CrossShardReceipt::prove_receipts_batch(&[wrong_recipient]).unwrap();
        let mut bad_anchored = HashMap::new();
        bad_anchored.insert((ShardId(0), BlockHeight::new(5)), bad_root);
        assert!(BlockApplicator::apply_block_for_shard(
            &mut utxo,
            &cb,
            &[],
            &proven_wrong_recip,
            BlockHeight::new(6),
            BlockHeight::new(100_000),
            Amount::ZERO,
            None,
            ShardId(1),
            active_shards,
            &bad_anchored,
        )
        .is_err());

        // 4. Recibo legítimo con MerkleProof válida contra raíz anclada -> aceptado
        BlockApplicator::apply_block_for_shard(
            &mut utxo,
            &cb,
            &[],
            &proven_valid,
            BlockHeight::new(6),
            BlockHeight::new(100_000),
            Amount::ZERO,
            None,
            ShardId(1),
            active_shards,
            &anchored,
        )
        .expect("recibo legítimo debe ser acreditado");
        assert!(utxo.is_receipt_consumed(&valid_receipt.receipt_id()));
    }

    #[test]
    fn test_aud17_c02_m01_m02_receipts_unbond_coinbase_maturity_and_account_index() {
        let active_shards = 2u16;
        let mut addr_s0 = [0u8; 64];
        addr_s0[0] = 0;
        let addr_s0 = Hash512::from_bytes(addr_s0);
        let mut addr_s1 = [0u8; 64];
        addr_s1[0] = 1;
        let addr_s1 = Hash512::from_bytes(addr_s1);

        // AUD17-C02: Unbonding request solo marca anti-replay en Shard 0 y NO acredita UTXO
        let unbond = CrossShardReceipt::new_unbond_request(
            ShardId(1),
            BlockHeight::new(10),
            Hash512::from_bytes([0x77; 64]),
            addr_s1,
        );
        let mut utxo_s0 = UtxoSet::new();
        // Rechazado en shard != 0
        assert!(utxo_s0
            .apply_incoming_receipt(&unbond, ShardId(1), active_shards, BlockHeight::new(15))
            .is_err());
        let op_unbond = utxo_s0
            .apply_incoming_receipt(&unbond, ShardId::BEACON, active_shards, BlockHeight::new(15))
            .expect("unbond request válido en Shard 0");
        assert!(utxo_s0.is_receipt_consumed(&unbond.receipt_id()));
        assert!(!utxo_s0.contains(&op_unbond));
        assert_eq!(utxo_s0.len(), 0);
        // Replay rechazado
        assert!(utxo_s0
            .apply_incoming_receipt(&unbond, ShardId::BEACON, active_shards, BlockHeight::new(16))
            .is_err());

        // AUD18-M02: Coinbase receipt usa la altura del shard destino para COINBASE_MATURITY
        let cb_receipt = CrossShardReceipt {
            source_shard: ShardId(0),
            dest_shard: ShardId(1),
            source_height: BlockHeight::new(50),
            source_tx_id: Hash512::from_bytes([0x88; 64]),
            output_index: 0,
            recipient: addr_s1,
            amount: Amount::from_atomic(25_000),
            is_coinbase: true,
            is_unbond_request: false,
        };
        let mut utxo_s1 = UtxoSet::new();
        let op_cb = utxo_s1
            .apply_incoming_receipt(&cb_receipt, ShardId(1), active_shards, BlockHeight::new(120))
            .expect("coinbase receipt válido");
        let entry = utxo_s1.get(&op_cb).expect("entry creada");
        assert!(entry.is_coinbase);
        assert_eq!(entry.block_height, BlockHeight::new(120));

        // AUD17-M02: update_account_index_for_shard_block registra UTXO de incoming_receipts en banda INCOMING_RECEIPT_TX_IDX
        let (_, proven_cb) = CrossShardReceipt::prove_receipts_batch(&[cb_receipt.clone()]).unwrap();
        let (_, proven_unbond) = CrossShardReceipt::prove_receipts_batch(&[unbond.clone()]).unwrap();
        let cb_tx = CoinbaseBuilder::build(
            BlockHeight::new(120),
            Amount::ZERO,
            addr_s1,
            b"cb_idx",
        )
        .unwrap();
        BlockApplicator::update_account_index_for_shard_block(
            &mut utxo_s1,
            &cb_tx,
            &[],
            &[proven_cb[0].clone(), proven_unbond[0].clone()],
            BlockHeight::new(120),
            ShardId(1),
            active_shards,
        );
        let expected_ref = CompactInputRef::new_in_shard(1, 120, INCOMING_RECEIPT_TX_IDX, 0);
        assert_eq!(
            utxo_s1.account_index().resolve_outpoint(expected_ref),
            Some(op_cb)
        );
        let unbond_ref = CompactInputRef::new_in_shard(1, 120, INCOMING_RECEIPT_TX_IDX, 1);
        assert_eq!(utxo_s1.account_index().resolve_outpoint(unbond_ref), None);
        let _ = addr_s0;
    }

    #[test]
    fn test_aud18_m02_cross_shard_coinbase_maturity_uses_dest_height() {
        let active_shards = 2u16;
        let mut addr_s1 = [0u8; 64];
        addr_s1[0] = 1;
        let addr_s1 = Hash512::from_bytes(addr_s1);

        let cb_receipt = CrossShardReceipt {
            source_shard: ShardId(0),
            dest_shard: ShardId(1),
            source_height: BlockHeight::new(5),
            source_tx_id: Hash512::from_bytes([0x99; 64]),
            output_index: 0,
            recipient: addr_s1,
            amount: Amount::from_atomic(50_000),
            is_coinbase: true,
            is_unbond_request: false,
        };

        // 1. Verificar UtxoSet::apply_incoming_receipt
        let mut utxo_s1 = UtxoSet::new();
        let op = utxo_s1
            .apply_incoming_receipt(&cb_receipt, ShardId(1), active_shards, BlockHeight::new(500))
            .expect("coinbase receipt válido");
        let entry = utxo_s1.get(&op).expect("entry creada");
        assert!(entry.is_coinbase);
        assert_eq!(entry.block_height, BlockHeight::new(500));
        assert!(!entry.is_mature(BlockHeight::new(500)));
        assert!(!entry.is_mature(BlockHeight::new(599)));
        assert!(entry.is_mature(BlockHeight::new(600)));

        // 2. Verificar paridad en UtxoOverlay::apply_incoming_receipt
        let base = UtxoSet::new();
        let mut overlay = crate::overlay::UtxoOverlay::new(&base);
        let op_ov = overlay
            .apply_incoming_receipt(&cb_receipt, ShardId(1), active_shards, BlockHeight::new(500))
            .expect("coinbase receipt válido en overlay");
        let entry_ov = overlay.get(&op_ov).expect("entry creada en overlay");
        assert!(entry_ov.is_coinbase);
        assert_eq!(entry_ov.block_height, BlockHeight::new(500));
        assert!(!entry_ov.is_mature(BlockHeight::new(500)));
        assert!(!entry_ov.is_mature(BlockHeight::new(599)));
        assert!(entry_ov.is_mature(BlockHeight::new(600)));
    }
}
