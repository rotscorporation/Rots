//! Trabajador de consenso BFT que valida propuestas, gestiona votos y ejecuta commits en disco.

use std::sync::{Arc, Mutex, MutexGuard};

use rots_consensus_bft::BftEngine;
use rots_consensus_types::{
    Block, QuorumCertificate, Vote, MAX_BLOCK_WEIGHT_BYTES,
};
use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_crypto_threshold::decryption::DecryptionShare;
use rots_mempool::{
    EncryptedMempoolEntry, InclusionList, Mempool, MempoolError, SignedInclusionList,
};
use rots_monetary::BlockRewardCalculator;
use rots_staking::{EquivocationProof, StakingPool};
use rots_storage::{ChainMetadata, Database, PruningPolicy};
use rots_tx::{CoinbaseBuilder, Transaction};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{AccountLedgerState, BlockApplicator, UtxoSet};

/// Dominio de separación para la raíz criptográfica de estado global (UTXO + Staking + Cuentas).
pub const DOMAIN_GLOBAL_STATE_ROOT: &[u8] = b"ROTS-GLOBAL-STATE-ROOT-V2";

/// Adquiere un `Mutex` sin pánico por envenenamiento (`PoisonError`).
#[inline]
fn lock_sync<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Calcula la raíz criptográfica global del estado del bloque comprometiendo UTXO, StakingPool y AccountLedgerState
/// (cierra C-UTXO-03). Si ni staking ni cuentas están habilitados (tests aislados), retorna `utxo_root`.
pub fn compute_global_state_root(
    utxo_root: Hash512,
    staking_root: Option<Hash512>,
    account_root: Option<Hash512>,
) -> Hash512 {
    match (staking_root, account_root) {
        (None, None) => utxo_root,
        (st, ac) => {
            let mut buf = [0u8; 192];
            buf[0..64].copy_from_slice(utxo_root.as_bytes());
            buf[64..128].copy_from_slice(st.unwrap_or(Hash512::ZERO).as_bytes());
            buf[128..192].copy_from_slice(ac.unwrap_or(Hash512::ZERO).as_bytes());
            hash512_with_domain(DOMAIN_GLOBAL_STATE_ROOT, &buf)
        }
    }
}

/// Estado compartido del motor de consenso para el nodo validador.
pub struct ConsensusWorker {
    pub engine: BftEngine,
    pub db: Arc<Mutex<Database>>,
    pub utxo_set: Arc<Mutex<UtxoSet>>,
    pub mempool: Arc<Mutex<Mempool>>,
    pub total_emission_blocks: BlockHeight,
    pub last_committed_height: BlockHeight,
    pub account_state: Option<Arc<Mutex<AccountLedgerState>>>,
    pub pruning_policy: Option<PruningPolicy>,
    pub staking_pool: Option<Arc<Mutex<StakingPool>>>,
    pub max_committee_size: Option<usize>,
    pub committed_epoch_hashes: Vec<Hash512>,
    pub committed_epoch_qc_entropy: Vec<Hash512>,
    pub pending_equivocations: Vec<(Vote, Vote)>,
    pub active_crlist: InclusionList,
}

impl ConsensusWorker {
    pub fn new(
        mut engine: BftEngine,
        db: Arc<Mutex<Database>>,
        utxo_set: Arc<Mutex<UtxoSet>>,
        mempool: Arc<Mutex<Mempool>>,
        total_emission_blocks: BlockHeight,
    ) -> Self {
        let last_committed_height = {
            let db_lock = lock_sync(&db);
            let meta = db_lock.load_metadata().ok().flatten();
            if let Some(m) = meta {
                let mut recent_blocks = Vec::new();
                let mut committed_hashes = Vec::new();
                if m.highest_height > BlockHeight::GENESIS {
                    if let Ok(block) = db_lock.get_block_by_height(m.highest_height) {
                        committed_hashes.push(block.block_hash());
                        recent_blocks.push(block);
                    } else if let Ok(hdr) = db_lock.get_block_header_by_height(m.highest_height) {
                        committed_hashes.push(hdr.block_hash());
                    }
                }
                // Restaurar también la cadena de bloques certificados por `highest_qc` que aún no
                // habían alcanzado finalidad 2-chain al apagarse el nodo (evita salto de altura al reiniciar).
                if !m.highest_qc.is_genesis() {
                    let mut curr_hash = m.highest_qc.block_hash;
                    let mut hops = 0usize;
                    while !curr_hash.is_zero() && hops < 16 {
                        hops += 1;
                        if recent_blocks.iter().any(|b| b.block_hash() == curr_hash) {
                            break;
                        }
                        if let Ok(pending_block) = db_lock.get_block_by_hash(&curr_hash) {
                            let parent = pending_block.header.parent_hash;
                            let h = pending_block.header.height;
                            recent_blocks.push(pending_block);
                            if h <= m.highest_height {
                                break;
                            }
                            curr_hash = parent;
                        } else {
                            break;
                        }
                    }
                }
                engine.restore_state(m.highest_qc.clone(), recent_blocks, committed_hashes);
                let mut highest_known_view = m
                    .highest_view
                    .max(m.highest_qc.view)
                    .max(engine.safety.locked_qc.view);
                if let Some(last_voted) = engine.safety.last_voted_view {
                    highest_known_view = highest_known_view.max(last_voted);
                }
                if highest_known_view >= engine.pacemaker.current_view() {
                    engine.pacemaker.advance_to(highest_known_view.next());
                }
                m.highest_height
            } else {
                if let Some(last_voted) = engine.safety.last_voted_view {
                    engine.pacemaker.advance_to(last_voted.next());
                }
                BlockHeight::GENESIS
            }
        };

        Self {
            engine,
            db,
            utxo_set,
            mempool,
            total_emission_blocks,
            last_committed_height,
            account_state: None,
            pruning_policy: None,
            staking_pool: None,
            max_committee_size: None,
            committed_epoch_hashes: Vec::new(),
            committed_epoch_qc_entropy: Vec::new(),
            pending_equivocations: Vec::new(),
            active_crlist: InclusionList::default(),
        }
    }

    /// Configura el pool de staking dinámico para la rotación de comités por época.
    pub fn set_staking_pool(&mut self, pool: Arc<Mutex<StakingPool>>) {
        self.staking_pool = Some(pool);
    }

    /// Configura el límite máximo de validadores para crecimiento dinámico del comité BFT.
    pub fn set_max_committee_size(&mut self, max_size: usize) {
        self.max_committee_size = Some(max_size);
    }

    /// Configura el estado consolidado de cuentas en memoria.
    pub fn set_account_state(&mut self, state: Arc<Mutex<AccountLedgerState>>) {
        self.account_state = Some(state);
    }

    /// Configura la política de poda de historial en disco (ej. 31 días / 669.600 bloques de 4s).
    pub fn set_pruning_policy(&mut self, policy: PruningPolicy) {
        self.pruning_policy = Some(policy);
    }

    /// Valida que toda transacción con depósito a `staking_reserve_address()` cumpla las reglas
    /// de `StakingPool` ANTES de ser aceptada en mempool o bloque (cierra C-STK-02: evita quemar fondos).
    fn validate_tx_staking_rules(
        tx: &Transaction,
        pool: &StakingPool,
    ) -> Result<(), String> {
        let reserve_addr = rots_staking::staking_reserve_address();
        for out in &tx.outputs {
            if out.recipient_pubkey_hash == reserve_addr {
                if out.is_confidential() || out.amount.is_zero() {
                    return Err("Depósito de staking confidencial o con monto cero rechazado".into());
                }
                let first_in = tx
                    .inputs
                    .first()
                    .ok_or_else(|| "Depósito de staking sin entrada".to_string())?;
                pool.validate_stake_deposit(&first_in.public_key, out.amount)
                    .map_err(|e| format!("Depósito de staking inválido: {e}"))?;
            }
        }
        Ok(())
    }

    /// Ejecuta de forma 100% pura y determinista la transición completa de un bloque sobre
    /// `(utxo_set, staking_pool, account_state)`:
    /// 1. Verifica y aplica evidencias de equivocación on-chain (`block.equivocations`) -> slashing determinista (C-BFT-02).
    /// 2. Extrae cuota reciclada de fondos confiscados respaldados (`recycled_portion`) (C-STK-01).
    /// 3. Valida depósitos de staking antes de aplicar TXs para impedir quema de depósitos inválidos (C-STK-02).
    /// 4. Aplica `BlockApplicator::apply_block_with_recycling(...)`.
    /// 5. Aplica depósitos, señales de unbonding y libera unbondings maduros DENTRO de la transición antes de calcular `state_root` (C-BFT-04).
    /// 6. Consolida `AccountLedgerState` y calcula el `state_root` global unificado (C-UTXO-03).
    ///
    /// Retorna `(global_state_root, recycled_portion, new_committee_opt)`.
    #[allow(clippy::too_many_arguments)]
    fn execute_block_transition(
        utxo_set: &mut UtxoSet,
        mut staking_opt: Option<&mut StakingPool>,
        mut account_opt: Option<&mut AccountLedgerState>,
        block: &Block,
        total_emission_blocks: BlockHeight,
        epoch_hashes_for_beacon: &[Hash512],
        epoch_qc_entropy: &[Hash512],
        max_committee_size: Option<usize>,
    ) -> Result<(Hash512, Amount, Option<rots_consensus_types::ValidatorSet>), String> {
        let mut new_committee_opt = None;

        // 1. Procesar evidencias de equivocación on-chain (C-BFT-02) y extraer cuota reciclada (C-STK-01)
        let recycled_portion = if let Some(ref mut pool) = staking_opt {
            for (v1, v2) in &block.equivocations {
                let proof = EquivocationProof::new(v1.clone(), v2.clone(), pool.active_committee())
                    .map_err(|e| format!("Evidencia de equivocación on-chain inválida: {e}"))?;
                pool.slash_equivocation(&proof)
                    .map_err(|e| format!("Fallo aplicando slashing on-chain: {e}"))?;
                new_committee_opt = Some(pool.active_committee().clone());
            }
            // Validar depósitos de staking ANTES de aplicar TXs (cierra quema en C-STK-02)
            for tx in block.regular_transactions() {
                Self::validate_tx_staking_rules(tx, pool)?;
            }
            pool.take_slashed_for_recycling()
        } else {
            if !block.equivocations.is_empty() {
                return Err("Bloque contiene evidencias de equivocación sin StakingPool activo".into());
            }
            Amount::ZERO
        };

        // 2. Aplicar atómicamente todas las TXs + Coinbase (incorporando recycled_portion)
        BlockApplicator::apply_block_with_recycling(
            utxo_set,
            block.coinbase(),
            block.regular_transactions(),
            block.header.height,
            total_emission_blocks,
            recycled_portion,
        )
        .map_err(|e| {
            format!(
                "Transición de estado inválida para bloque {}: {}",
                block.header.height, e
            )
        })?;

        // 3. Procesar mutaciones de staking + unbondings maduros ANTES de calcular state_root (C-BFT-04)
        let staking_root = if let Some(ref mut pool) = staking_opt {
            let reserve_addr = rots_staking::staking_reserve_address();
            let unbond_addr = rots_staking::staking_unbond_address();
            for tx in block.regular_transactions() {
                for out in &tx.outputs {
                    if out.recipient_pubkey_hash == reserve_addr
                        && !out.is_confidential()
                        && !out.amount.is_zero()
                    {
                        if let Some(first_in) = tx.inputs.first() {
                            if !first_in.public_key.is_empty() {
                                pool.process_stake_deposit(
                                    first_in.public_key.clone(),
                                    out.amount,
                                    block.header.height.as_u64(),
                                )
                                .map_err(|e| {
                                    format!(
                                        "Fallo al aplicar depósito de staking en bloque #{}: {e}",
                                        block.header.height
                                    )
                                })?;
                            }
                        }
                    } else if out.recipient_pubkey_hash == unbond_addr && !out.is_confidential() {
                        if let Some(first_in) = tx.inputs.first() {
                            if !first_in.public_key.is_empty() {
                                let val_id = rots_crypto_hash::hash512(&first_in.public_key);
                                let _ = pool.start_unbonding(&val_id, block.header.height.as_u64());
                            }
                        }
                    }
                }
            }

            let mut all_released = pool.process_mature_unbondings(block.header.height.as_u64());
            let mut released_deleg =
                pool.process_mature_delegation_unbondings(block.header.height.as_u64());
            all_released.append(&mut released_deleg);

            if !all_released.is_empty() {
                // Clave determinista basada únicamente en (height, idx) para que coincida antes y después de firmar header
                let release_tx_id = hash512_with_domain(
                    b"ROTS-UNBONDING-RELEASE-TXID-V1",
                    &block.header.height.as_u64().to_le_bytes(),
                );
                for (idx, (val_id, amt)) in all_released.into_iter().enumerate() {
                    if amt.is_zero() {
                        continue;
                    }
                    let outpoint = rots_tx::OutPoint::new(release_tx_id, (10_000 + idx) as u32);
                    let entry = rots_utxo::UtxoEntry::new_regular(
                        rots_tx::TxOutput::new(amt, val_id),
                        block.header.height,
                    );
                    utxo_set.insert(outpoint, entry);
                }
            }

            // Transición determinista de época si cruzamos frontera
            if pool.schedule().is_epoch_boundary(block.header.height)
                && !epoch_hashes_for_beacon.is_empty()
            {
                let target_committee_size = if let Some(max_size) = max_committee_size {
                    let eligible_count = pool
                        .all_candidates()
                        .iter()
                        .filter(|c| c.is_eligible())
                        .count();
                    eligible_count.clamp(pool.active_committee().len(), max_size)
                } else {
                    pool.active_committee().len()
                };
                if let Ok(Some(elected)) = pool.try_epoch_transition_with_entropy(
                    block.header.height,
                    epoch_hashes_for_beacon,
                    epoch_qc_entropy,
                    target_committee_size,
                ) {
                    new_committee_opt = Some(elected.clone());
                }
            }

            Some(pool.state_root())
        } else {
            None
        };

        // 4. Consolidar AccountLedgerState y obtener su raíz (C-UTXO-03)
        let account_root = if let Some(ref mut acc_state) = account_opt {
            acc_state.consolidate_from_utxo_set(utxo_set, block.header.height);
            Some(acc_state.compute_state_root())
        } else {
            None
        };

        let global_root = compute_global_state_root(utxo_set.state_root(), staking_root, account_root);
        Ok((global_root, recycled_portion, new_committee_opt))
    }

    /// Reconstruye el vector de hashes de época hasta `height` (excluyendo el bloque actual aún sin sellar)
    /// más la entropía de QCs acumulada, garantizando determinismo incluso tras reinicio.
    fn collect_epoch_entropy(&self, up_to_height: BlockHeight) -> (Vec<Hash512>, Vec<Hash512>) {
        let hashes = self.committed_epoch_hashes.clone();
        if let Some(ref pool_arc) = self.staking_pool {
            let blocks_per_epoch = lock_sync(pool_arc).schedule().blocks_per_epoch;
            if (hashes.len() as u64) < blocks_per_epoch && up_to_height.as_u64() > 0 {
                let start_height = up_to_height
                    .as_u64()
                    .saturating_add(1)
                    .saturating_sub(blocks_per_epoch)
                    .max(1);
                let db = lock_sync(&self.db);
                let mut restored = Vec::with_capacity(blocks_per_epoch as usize);
                let mut restored_qc = Vec::with_capacity(blocks_per_epoch as usize);
                for h in start_height..=up_to_height.as_u64() {
                    if let Ok(hdr) = db.get_block_header_by_height(BlockHeight::new(h)) {
                        restored.push(hdr.block_hash());
                        if !hdr.justify_qc.is_genesis() {
                            restored_qc.push(hdr.justify_qc.signatures_commitment());
                        }
                    }
                }
                if restored.len() > hashes.len() {
                    return (restored, restored_qc);
                }
            }
        }
        (hashes, self.committed_epoch_qc_entropy.clone())
    }

    /// Inserta y valida una transacción en la mempool contra el estado UTXO y reglas de staking actuales.
    pub fn insert_mempool_tx(&mut self, tx: Transaction, now: u64) -> Result<Hash512, MempoolError> {
        if let Some(ref pool_arc) = self.staking_pool {
            let pool = lock_sync(pool_arc);
            if let Err(e) = Self::validate_tx_staking_rules(&tx, &pool) {
                return Err(MempoolError::UtxoValidationFailed(
                    rots_utxo::UtxoError::MonetaryError(e),
                ));
            }
        }
        let utxo = lock_sync(&self.utxo_set);
        let mut mempool = lock_sync(&self.mempool);
        mempool.insert(tx, &utxo, self.last_committed_height, now)
    }

    /// Inserta una transacción cifrada en la mempool a ciegas usando el reloj actual confiable
    /// y genera automáticamente nuestra cuota de descifrado si poseemos clave de umbral.
    pub fn insert_encrypted_mempool_tx_with_share(
        &mut self,
        entry: EncryptedMempoolEntry,
        now: u64,
    ) -> Result<(Hash512, Option<DecryptionShare>), MempoolError> {
        let utxo = lock_sync(&self.utxo_set);
        let mut mempool = lock_sync(&self.mempool);
        let blind_id = mempool.insert_encrypted_at(entry, &utxo, now)?;

        let mut generated_share = None;
        if self.engine.my_threshold_share.is_some() && self.engine.threshold_key_set.is_some() {
            if let Some(entry_mut) = mempool.get_encrypted_mut(&blind_id) {
                if let Ok(share) = self.engine.generate_decryption_share(entry_mut.payload.inner()) {
                    if let Some(key_set) = &self.engine.threshold_key_set {
                        if entry_mut.add_share(share.clone(), key_set).is_ok() {
                            generated_share = Some(share);
                        }
                    }
                }
            }
        }

        Ok((blind_id, generated_share))
    }

    /// Inserta una transacción cifrada en la mempool a ciegas y genera automáticamente nuestra cuota si poseemos clave de umbral.
    pub fn insert_encrypted_mempool_tx(
        &mut self,
        entry: EncryptedMempoolEntry,
    ) -> Result<Hash512, MempoolError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (blind_id, _) = self.insert_encrypted_mempool_tx_with_share(entry, now)?;
        Ok(blind_id)
    }

    /// Verifica e integra una `SignedInclusionList` recibida de un validador del comité activo.
    pub fn handle_signed_crlist(&mut self, signed: &SignedInclusionList) -> Result<usize, String> {
        let val = self
            .engine
            .validator_set
            .get(&signed.validator_id)
            .ok_or_else(|| "Emisor de SignedInclusionList no pertenece al comité activo".to_string())?;
        signed
            .verify(&val.public_key)
            .map_err(|e| format!("Firma inválida en SignedInclusionList: {e}"))?;
        let current_view = self.engine.pacemaker.current_view().as_u64();
        if signed.view.saturating_add(2) < current_view {
            return Err("SignedInclusionList obsoleta para la vista actual".into());
        }
        let utxo = lock_sync(&self.utxo_set);
        let mut added = 0usize;
        for tx in &signed.list.required_transactions {
            if self.active_crlist.required_transactions.len() >= 128 {
                break;
            }
            if !self
                .active_crlist
                .required_transactions
                .iter()
                .any(|existing| existing.tx_id() == tx.tx_id())
                && utxo
                    .validate_transaction(tx, self.last_committed_height)
                    .is_ok()
            {
                self.active_crlist.required_transactions.push(tx.clone());
                added += 1;
            }
        }
        Ok(added)
    }

    /// Procesa una cuota de descifrado con prueba verificable recibida de la red para una transacción cifrada en mempool.
    pub fn handle_decryption_share(
        &mut self,
        blind_id: &Hash512,
        share: DecryptionShare,
        now: u64,
    ) -> Result<bool, String> {
        let key_set = match &self.engine.threshold_key_set {
            Some(ks) => ks.clone(),
            None => return Err("Conjunto de claves por umbral no configurado en el nodo".into()),
        };

        let threshold_reached = {
            let mut mempool = lock_sync(&self.mempool);
            mempool
                .add_decryption_share(blind_id, share, &key_set)
                .map_err(|e| format!("Fallo al agregar cuota de descifrado: {}", e))?
        };

        if threshold_reached {
            let utxo = lock_sync(&self.utxo_set);
            let mut mempool = lock_sync(&self.mempool);
            let pqc_dk = self.engine.pqc_decaps_key.as_ref();
            let _ = mempool.promote_encrypted_to_plain(
                blind_id,
                &utxo,
                self.last_committed_height,
                now,
                &key_set,
                pqc_dk,
            );
        }

        Ok(threshold_reached)
    }

    /// Responde a un desafío de autenticación criptográfica de peer P2P firmando obligatoriamente
    /// sobre el transcript de sesión ML-KEM-1024 (`b"rots_peer_auth_v2:" || nonce || val_id || transcript`).
    pub fn respond_to_challenge(
        &self,
        nonce: &[u8],
        session_transcript: &[u8; 64],
    ) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let pk = self.engine.my_keypair.public_key().as_bytes().to_vec();
        let val_id = rots_crypto_hash::hash512(&pk).as_bytes().to_vec();
        let mut buf = Vec::with_capacity(18 + nonce.len() + val_id.len() + 64);
        buf.extend_from_slice(b"rots_peer_auth_v2:");
        buf.extend_from_slice(nonce);
        buf.extend_from_slice(&val_id);
        buf.extend_from_slice(session_transcript);
        let digest = rots_crypto_hash::hash512(&buf);
        let sig = self.engine.my_keypair.sign(digest.as_bytes()).ok()?;
        Some((sig.as_bytes().to_vec(), pk, val_id))
    }

    /// Escanea transacciones de la mempool a ciegas que ya cuentan con quórum de cuotas y las promociona a la mempool regular.
    pub fn process_ready_encrypted_transactions(&mut self, now: u64) -> Result<Vec<Hash512>, String> {
        let key_set = match &self.engine.threshold_key_set {
            Some(ks) => ks.clone(),
            None => return Ok(Vec::new()),
        };

        let ready_ids: Vec<Hash512> = {
            let mempool = lock_sync(&self.mempool);
            mempool
                .encrypted_entries()
                .filter(|e| e.has_threshold_shares(key_set.threshold))
                .map(|e| e.blind_id)
                .collect()
        };

        let mut promoted = Vec::new();
        let utxo = lock_sync(&self.utxo_set);
        let mut mempool = lock_sync(&self.mempool);
        let pqc_dk = self.engine.pqc_decaps_key.as_ref();

        for blind_id in ready_ids {
            if let Ok(tx_id) = mempool.promote_encrypted_to_plain(
                &blind_id,
                &utxo,
                self.last_committed_height,
                now,
                &key_set,
                pqc_dk,
            ) {
                promoted.push(tx_id);
            }
        }

        Ok(promoted)
    }

    /// Comprueba si este nodo es el proponente legítimo para la vista actual.
    pub fn is_current_leader(&self) -> bool {
        let current_view = self.engine.pacemaker.current_view();
        let leader = self.engine.validator_set.select_leader(current_view);
        leader.validator_id == self.engine.my_id
    }

    /// Obtiene los bloques ancestros aún no finalizados (committed) entre `last_committed_height` y `parent_hash`
    /// ordenados ascendentemente por altura.
    pub fn get_uncommitted_ancestors(&self, parent_hash: &Hash512) -> Vec<Block> {
        let mut ancestors = Vec::new();
        let mut current_hash = *parent_hash;

        while !current_hash.is_zero() && !self.engine.committed_blocks().contains(&current_hash) {
            if let Some(b) = self.engine.state.get_block(&current_hash) {
                if b.header.height <= self.last_committed_height {
                    break;
                }
                ancestors.push(b.clone());
                current_hash = b.header.parent_hash;
            } else {
                break;
            }
        }

        ancestors.reverse();
        ancestors
    }

    /// Calcula el estado especulativo completo `(UtxoSet, Option<StakingPool>, Option<AccountLedgerState>)`
    /// tras reproducir todos los ancestros aún no comprometidos hasta `parent_hash`.
    fn compute_speculative_full_state(
        &self,
        parent_hash: &Hash512,
    ) -> Result<(UtxoSet, Option<StakingPool>, Option<AccountLedgerState>, Vec<Hash512>, Vec<Hash512>), String> {
        let mut utxo = lock_sync(&self.utxo_set).clone();
        let mut staking = self.staking_pool.as_ref().map(|p| lock_sync(p).clone());
        let mut account = self.account_state.as_ref().map(|a| lock_sync(a).clone());
        let (mut epoch_hashes, mut epoch_qc_entropy) =
            self.collect_epoch_entropy(self.last_committed_height);

        let ancestors = self.get_uncommitted_ancestors(parent_hash);
        for ancestor in ancestors {
            if !ancestor.header.justify_qc.is_genesis() {
                epoch_qc_entropy.push(ancestor.header.justify_qc.signatures_commitment());
            }
            let (_root, _recycled, new_comm) = Self::execute_block_transition(
                &mut utxo,
                staking.as_mut(),
                account.as_mut(),
                &ancestor,
                self.total_emission_blocks,
                &epoch_hashes,
                &epoch_qc_entropy,
                self.max_committee_size,
            )?;
            epoch_hashes.push(ancestor.block_hash());
            if new_comm.is_some() {
                epoch_hashes.clear();
                epoch_qc_entropy.clear();
            }
        }

        Ok((utxo, staking, account, epoch_hashes, epoch_qc_entropy))
    }

    /// Calcula el estado UTXO especulativo previo a la aplicación de un bloque que extiende `parent_hash`.
    pub fn compute_speculative_utxo_state(&self, parent_hash: &Hash512) -> Result<UtxoSet, String> {
        let (utxo, _, _, _, _) = self.compute_speculative_full_state(parent_hash)?;
        Ok(utxo)
    }

    /// Construye una propuesta de bloque con su `state_root` global real (incluyendo evidencias de equivocación
    /// on-chain, reciclaje, depósitos/unbondings maduros y estado de cuentas), firma nuestro propio voto y
    /// persiste `record_vote_and_lock` (cierra C-BFT-01, C-BFT-02, C-BFT-04, C-UTXO-03, C-STK-01, C-STK-02).
    pub fn propose_and_vote(&mut self, timestamp: u64) -> Result<(Block, Vote), String> {
        let parent_hash = self.engine.state.highest_qc.block_hash;
        let next_height = if let Some(parent_block) = self.engine.state.get_block(&parent_hash) {
            parent_block.header.height.next().unwrap_or(parent_block.header.height)
        } else if !self.engine.state.highest_qc.is_genesis() {
            self.engine
                .state
                .highest_qc
                .height
                .next()
                .unwrap_or(self.engine.state.highest_qc.height)
        } else {
            self.last_committed_height.next().unwrap_or(self.last_committed_height)
        };
        let crlist = self.active_crlist.clone();

        // Procesar y promocionar transacciones cifradas listas antes de seleccionar TXs
        let _ = self.process_ready_encrypted_transactions(timestamp);

        let (mut sim_utxo, mut sim_staking, mut sim_account, epoch_hashes, mut epoch_qc_entropy) =
            self.compute_speculative_full_state(&parent_hash)?;

        if !self.engine.state.highest_qc.is_genesis() {
            epoch_qc_entropy.push(self.engine.state.highest_qc.signatures_commitment());
        }

        // 1. Filtrar evidencias de equivocación pendientes válidas contra el comité especulativo
        let mut included_equivocations = Vec::new();
        let recycled_portion = if let Some(ref mut pool) = sim_staking {
            for (v1, v2) in &self.pending_equivocations {
                if included_equivocations.len()
                    >= rots_consensus_types::block::MAX_BLOCK_EQUIVOCATIONS
                {
                    break;
                }
                if let Ok(proof) =
                    EquivocationProof::new(v1.clone(), v2.clone(), pool.active_committee())
                {
                    if pool.slash_equivocation(&proof).is_ok() {
                        included_equivocations.push((v1.clone(), v2.clone()));
                    }
                }
            }
            pool.take_slashed_for_recycling()
        } else {
            Amount::ZERO
        };

        // 2. Seleccionar transacciones válidas de la mempool + crList respetando peso y reglas de staking
        let raw_txs = {
            let mempool = lock_sync(&self.mempool);
            let mut list = mempool.select_block_transactions(MAX_BLOCK_WEIGHT_BYTES);
            let mut current_weight: usize = list.iter().map(|t| t.size_bytes()).sum();
            for req_tx in &crlist.required_transactions {
                if !list.iter().any(|t| t.tx_id() == req_tx.tx_id()) {
                    let req_size = req_tx.size_bytes();
                    if current_weight.saturating_add(req_size) <= MAX_BLOCK_WEIGHT_BYTES {
                        current_weight = current_weight.saturating_add(req_size);
                        list.push(req_tx.clone());
                    }
                }
            }
            list
        };

        let mut valid_txs = Vec::with_capacity(raw_txs.len());
        let mut total_fees = Amount::ZERO;
        for tx in raw_txs {
            if let Some(ref pool) = sim_staking {
                if Self::validate_tx_staking_rules(&tx, pool).is_err() {
                    continue;
                }
            }
            if let Ok(fee) = sim_utxo.apply_transaction(&tx, next_height) {
                if let Ok(new_fees) = total_fees.checked_add(fee) {
                    total_fees = new_fees;
                    valid_txs.push(tx);
                }
            }
        }

        // 3. Construir Coinbase exacta (subsidio + reciclaje + comisiones)
        let subsidy = BlockRewardCalculator::block_reward_with_recycling(
            next_height,
            self.total_emission_blocks,
            recycled_portion,
        )
        .map_err(|e| format!("Error calculando recompensa de bloque: {e}"))?;
        let total_reward = subsidy
            .checked_add(total_fees)
            .map_err(|e| format!("Overflow sumando subsidio y comisiones: {e}"))?;
        let coinbase = CoinbaseBuilder::build(
            next_height,
            total_reward,
            self.engine.reward_address,
            b"rots_bft_block",
        )
        .map_err(|e| format!("Error construyendo coinbase: {e}"))?;
        sim_utxo.apply_coinbase(&coinbase, next_height);

        // 4. Aplicar staking + unbondings maduros + transición de época en estado simulado para obtener el state_root exacto
        let staking_root = if let Some(ref mut pool) = sim_staking {
            let reserve_addr = rots_staking::staking_reserve_address();
            let unbond_addr = rots_staking::staking_unbond_address();
            for tx in &valid_txs {
                for out in &tx.outputs {
                    if out.recipient_pubkey_hash == reserve_addr
                        && !out.is_confidential()
                        && !out.amount.is_zero()
                    {
                        if let Some(first_in) = tx.inputs.first() {
                            if !first_in.public_key.is_empty() {
                                let _ = pool.process_stake_deposit(
                                    first_in.public_key.clone(),
                                    out.amount,
                                    next_height.as_u64(),
                                );
                            }
                        }
                    } else if out.recipient_pubkey_hash == unbond_addr && !out.is_confidential() {
                        if let Some(first_in) = tx.inputs.first() {
                            if !first_in.public_key.is_empty() {
                                let val_id = rots_crypto_hash::hash512(&first_in.public_key);
                                let _ = pool.start_unbonding(&val_id, next_height.as_u64());
                            }
                        }
                    }
                }
            }
            let mut all_released = pool.process_mature_unbondings(next_height.as_u64());
            let mut released_deleg =
                pool.process_mature_delegation_unbondings(next_height.as_u64());
            all_released.append(&mut released_deleg);
            if !all_released.is_empty() {
                let release_tx_id = hash512_with_domain(
                    b"ROTS-UNBONDING-RELEASE-TXID-V1",
                    &next_height.as_u64().to_le_bytes(),
                );
                for (idx, (val_id, amt)) in all_released.into_iter().enumerate() {
                    if amt.is_zero() {
                        continue;
                    }
                    let outpoint = rots_tx::OutPoint::new(release_tx_id, (10_000 + idx) as u32);
                    let entry = rots_utxo::UtxoEntry::new_regular(
                        rots_tx::TxOutput::new(amt, val_id),
                        next_height,
                    );
                    sim_utxo.insert(outpoint, entry);
                }
            }
            if pool.schedule().is_epoch_boundary(next_height) && !epoch_hashes.is_empty() {
                let target_committee_size = if let Some(max_size) = self.max_committee_size {
                    let eligible_count = pool
                        .all_candidates()
                        .iter()
                        .filter(|c| c.is_eligible())
                        .count();
                    eligible_count.clamp(pool.active_committee().len(), max_size)
                } else {
                    pool.active_committee().len()
                };
                let _ = pool.try_epoch_transition_with_entropy(
                    next_height,
                    &epoch_hashes,
                    &epoch_qc_entropy,
                    target_committee_size,
                );
            }
            Some(pool.state_root())
        } else {
            None
        };

        let account_root = if let Some(ref mut acc) = sim_account {
            acc.consolidate_from_utxo_set(&sim_utxo, next_height);
            Some(acc.compute_state_root())
        } else {
            None
        };

        let global_state_root =
            compute_global_state_root(sim_utxo.state_root(), staking_root, account_root);

        let mut all_txs = Vec::with_capacity(1 + valid_txs.len());
        all_txs.push(coinbase);
        all_txs.extend(valid_txs);

        let block = self
            .engine
            .build_block_proposal_with_equivocations(
                next_height,
                timestamp,
                global_state_root,
                all_txs,
                included_equivocations,
            )
            .map_err(|e| format!("Error al proponer bloque: {}", e))?;

        // Verificar reglas de seguridad SafeNode y persistir voto + locked_qc atómicamente (cierra C-BFT-01)
        self.engine
            .safety
            .check_safe_node(&block.header)
            .map_err(|e| format!("Violación de seguridad SafeNode en propuesta propia: {}", e))?;

        let digest = Vote::compute_digest(&block.block_hash(), block.header.view, block.header.height);
        let signature = self
            .engine
            .my_keypair
            .sign(digest.as_bytes())
            .map_err(|e| format!("Error al firmar voto propio: {}", e))?;

        self.engine
            .safety
            .record_vote_and_lock(block.header.view, &block.header.justify_qc)
            .map_err(|e| format!("Error al persistir registro de voto y lock propio: {}", e))?;

        let my_vote = Vote {
            block_hash: block.block_hash(),
            view: block.header.view,
            height: block.header.height,
            voter: self.engine.my_id,
            signature: signature.as_bytes().to_vec(),
        };

        // Registramos nuestro propio voto en el motor y procesamos el QC si se alcanza quórum
        let qc_opt = self.handle_vote(my_vote.clone())?;
        if let Some(ref qc) = qc_opt {
            println!(
                "  [BFT Quórum] Certificado QC obtenido para Bloque #{} [Hash: {}]",
                block.header.height, qc.block_hash
            );
        }

        Ok((block, my_vote))
    }

    /// Comprueba si este nodo es un validador activo en el conjunto de consenso.
    pub fn is_validator(&self) -> bool {
        self.engine.validator_set.contains(&self.engine.my_id)
    }

    /// Valida una propuesta de bloque en modo observador (sin firmar ni emitir voto a la red).
    pub fn handle_proposal_observer(&mut self, block: &Block) -> Result<(), String> {
        if block.header.view.as_u64() >= u64::MAX - 1 {
            return Err("Vista de propuesta cercana a u64::MAX rechazada en observador".into());
        }
        if block.header.justify_qc.view >= block.header.view {
            return Err(format!(
                "QC de justificación con vista {} >= vista de propuesta {}",
                block.header.justify_qc.view, block.header.view
            ));
        }

        let expected_leader = self.engine.validator_set.select_leader(block.header.view);
        if block.header.proposer != expected_leader.validator_id {
            return Err(format!(
                "Proponente inválido para vista {}: esperado {}, recibido {}",
                block.header.view, expected_leader.validator_id, block.header.proposer
            ));
        }

        block
            .header
            .verify_proposer_signature(&expected_leader.public_key)
            .map_err(|e| format!("Firma de proponente inválida en observador: {}", e))?;

        if block.header.height.as_u64() >= 2 {
            if block.header.justify_qc.is_genesis() {
                return Err(format!(
                    "QC génesis no es válido para bloque de altura {}",
                    block.header.height
                ));
            }
            if block.header.parent_hash != block.header.justify_qc.block_hash {
                return Err(format!(
                    "parent_hash {} no coincide con justify_qc.block_hash {}",
                    block.header.parent_hash, block.header.justify_qc.block_hash
                ));
            }
        }
        if block.header.height.as_u64() != block.header.justify_qc.height.as_u64().saturating_add(1) {
            return Err(format!(
                "Altura no consecutiva con justify_qc: esperado {}, recibido {}",
                block.header.justify_qc.height.as_u64().saturating_add(1),
                block.header.height
            ));
        }

        self.engine
            .verify_qc_with_grace(&block.header.justify_qc)
            .map_err(|e| format!("QC de justificación inválido en observador: {}", e))?;

        if !block.verify_merkle_root() {
            return Err("Raíz de Merkle de transacciones inválida".into());
        }

        let total_weight = block.total_tx_weight_bytes();
        if total_weight > MAX_BLOCK_WEIGHT_BYTES {
            return Err(format!(
                "El bloque excede el límite de peso permitido ({} > {})",
                total_weight, MAX_BLOCK_WEIGHT_BYTES
            ));
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if block.header.timestamp > now.saturating_add(15) {
            return Err(format!(
                "Timestamp de bloque en el futuro: {} > {}",
                block.header.timestamp,
                now.saturating_add(15)
            ));
        }
        if let Some(parent) = self.engine.state.get_block(&block.header.parent_hash) {
            if block.header.height.as_u64() != parent.header.height.as_u64().saturating_add(1) {
                return Err("Altura del bloque no es consecutiva con su padre".into());
            }
            if block.header.timestamp < parent.header.timestamp {
                return Err("Timestamp del bloque es anterior al de su bloque padre".into());
            }
        }

        // 1. Validar la transición de estado global sobre ancestros y el bloque
        {
            let (mut spec_utxo, mut spec_staking, mut spec_account, epoch_hashes, mut epoch_qc_entropy) =
                self.compute_speculative_full_state(&block.header.parent_hash)?;
            if !block.header.justify_qc.is_genesis() {
                epoch_qc_entropy.push(block.header.justify_qc.signatures_commitment());
            }
            let (expected_state_root, _, _) = Self::execute_block_transition(
                &mut spec_utxo,
                spec_staking.as_mut(),
                spec_account.as_mut(),
                block,
                self.total_emission_blocks,
                &epoch_hashes,
                &epoch_qc_entropy,
                self.max_committee_size,
            )?;

            if block.header.state_root != expected_state_root {
                return Err(format!(
                    "Discrepancia de state_root en bloque {}: esperado {}, recibido {}",
                    block.header.height, expected_state_root, block.header.state_root
                ));
            }
        }

        // 2. Registrar el bloque en el árbol de consenso local
        self.engine
            .safety
            .update_locked_qc(&block.header.justify_qc)
            .map_err(|e| format!("Fallo al actualizar locked_qc en observador: {}", e))?;
        self.engine.state.add_block(block.clone());
        if block.header.justify_qc.view > self.engine.state.highest_qc.view {
            self.engine.state.highest_qc = block.header.justify_qc.clone();
        }
        if block.header.view >= self.engine.pacemaker.current_view() {
            self.engine.pacemaker.advance_to(block.header.view.next());
        }
        let _ = self.engine.state.process_commit(&block.header.justify_qc);
        self.persist_committed_blocks()?;

        Ok(())
    }

    /// Procesa una propuesta recibida de otro validador:
    /// 1. Prevalida firma del proponente, líder, QC, Merkle, crList y SafeNode ANTES de clonar UTXO (cierra DoS).
    /// 2. Valida la transición de estado global unificada (UTXO + Staking + Cuentas + unbondings).
    /// 3. Emite el voto y persiste `record_vote_and_lock`.
    pub fn handle_proposal(&mut self, block: &Block) -> Result<Vote, String> {
        let crlist = self.active_crlist.clone();

        // 0. Prevalidación criptográfica y de consenso SIN clonar estado (anti-DoS)
        self.engine
            .prevalidate_proposal(block, &crlist, MAX_BLOCK_WEIGHT_BYTES)
            .map_err(|e| format!("Propuesta inválida: {}", e))?;

        // 1. Validar la transición de estado global sobre ancestros y el bloque
        {
            let (mut spec_utxo, mut spec_staking, mut spec_account, epoch_hashes, mut epoch_qc_entropy) =
                self.compute_speculative_full_state(&block.header.parent_hash)?;
            if !block.header.justify_qc.is_genesis() {
                epoch_qc_entropy.push(block.header.justify_qc.signatures_commitment());
            }
            let (expected_state_root, _, _) = Self::execute_block_transition(
                &mut spec_utxo,
                spec_staking.as_mut(),
                spec_account.as_mut(),
                block,
                self.total_emission_blocks,
                &epoch_hashes,
                &epoch_qc_entropy,
                self.max_committee_size,
            )?;

            if block.header.state_root != expected_state_root {
                return Err(format!(
                    "Discrepancia de state_root en bloque {}: esperado {}, recibido {}",
                    block.header.height, expected_state_root, block.header.state_root
                ));
            }
        }

        // 2. Firmar voto y persistir record_vote_and_lock
        let vote = self
            .engine
            .handle_proposal(block, &crlist, MAX_BLOCK_WEIGHT_BYTES)
            .map_err(|e| format!("Propuesta inválida: {}", e))?;

        // 3. Aplicar finalidad justificada por header.justify_qc a disco y estado
        self.persist_committed_blocks()?;

        // 4. Registrar nuestro propio voto y procesar QC si alcanza quórum
        let qc_opt = self.handle_vote(vote.clone())?;
        if let Some(ref qc) = qc_opt {
            println!(
                "  [BFT Quórum] Certificado QC obtenido para Bloque #{} [Hash: {}]",
                block.header.height, qc.block_hash
            );
        }

        Ok(vote)
    }

    /// Procesa un voto recibido. Si se alcanza quórum, retorna el QuorumCertificate generado.
    /// Ante doble voto (equivocación), encola la evidencia verificada para inclusión on-chain
    /// en lugar de mutar `ValidatorSet` localmente (cierra C-BFT-02).
    pub fn handle_vote(&mut self, vote: Vote) -> Result<Option<QuorumCertificate>, String> {
        let equivocation_vote1 = if let Some((prev_hash, prev_height, prev_sig)) =
            self.engine.state.voted_in_view.get(&(vote.view, vote.voter))
        {
            if *prev_hash != vote.block_hash {
                Some(Vote {
                    block_hash: *prev_hash,
                    view: vote.view,
                    height: *prev_height,
                    voter: vote.voter,
                    signature: prev_sig.clone(),
                })
            } else {
                None
            }
        } else {
            None
        };

        let result = self.engine.handle_vote(vote.clone());

        // C-BFT-02: NO mutar ValidatorSet localmente; encolar evidencia válida para inclusión determinista on-chain
        if let Some(vote1) = equivocation_vote1 {
            if EquivocationProof::new(vote1.clone(), vote.clone(), &self.engine.validator_set).is_ok()
            {
                let already_queued = self
                    .pending_equivocations
                    .iter()
                    .any(|(a, _)| a.voter == vote.voter && a.view == vote.view);
                if !already_queued && self.pending_equivocations.len() < 128 {
                    self.pending_equivocations.push((vote1, vote.clone()));
                }
            }
        }

        let qc_opt = result.map_err(|e| format!("Error al procesar voto: {}", e))?;

        if let Some(ref qc) = qc_opt {
            if qc.view > self.engine.state.highest_qc.view {
                self.engine.state.highest_qc = qc.clone();
            }
            if self.engine.validator_set.validators().len() > 32 {
                if let Ok(stark_qc) = qc.aggregate_to_stark(&self.engine.validator_set) {
                    let _ = qc.verify_stark_aggregated(&stark_qc, &self.engine.validator_set);
                }
            }
            self.persist_committed_blocks()?;
            {
                let db = lock_sync(&self.db);
                if let Some(certified_block) = self.engine.state.get_block(&qc.block_hash) {
                    let _ = db.put_block_by_hash_only(certified_block);
                }
                db.put_qc(qc)
                    .map_err(|e| format!("Fallo al guardar QC: {}", e))?;
            }
        }

        Ok(qc_opt)
    }

    /// Procesa un QuorumCertificate recibido vía gossip.
    /// NO fija `locked_qc` con un QC 1-chain (regla estricta HotStuff 2-chain para preservar viveza).
    pub fn handle_qc(&mut self, qc: &QuorumCertificate) -> Result<(), String> {
        if qc.is_genesis() {
            return Err("QC génesis no es aceptable vía gossip".into());
        }
        self.engine
            .verify_qc_with_grace(qc)
            .map_err(|e| format!("QC inválido recibido vía gossip: {}", e))?;

        // Solo actualizar locked_qc si el bloque certificado existe localmente y tiene un justify_qc (2-chain parent QC)
        if let Some(parent_justify) = self
            .engine
            .state
            .get_block(&qc.block_hash)
            .map(|b| b.header.justify_qc.clone())
        {
            self.engine
                .safety
                .update_locked_qc(&parent_justify)
                .map_err(|e| format!("Fallo al actualizar locked_qc 2-chain: {}", e))?;
        }

        if qc.view > self.engine.state.highest_qc.view {
            self.engine.state.highest_qc = qc.clone();
        }
        self.engine.pacemaker.advance_to(qc.view.next());
        let _ = self.engine.state.process_commit(qc);
        self.persist_committed_blocks()?;
        {
            let db = lock_sync(&self.db);
            if let Some(certified_block) = self.engine.state.get_block(&qc.block_hash) {
                let _ = db.put_block_by_hash_only(certified_block);
            }
            db.put_qc(qc)
                .map_err(|e| format!("Fallo al guardar QC: {}", e))?;
        }
        Ok(())
    }

    /// Aplica y persiste un bloque ya certificado (tanto en commit normal como en sync histórico).
    fn commit_single_block_to_state_and_disk(
        &mut self,
        block: &Block,
        best_qc_override: Option<QuorumCertificate>,
    ) -> Result<(), String> {
        let (epoch_hashes, mut epoch_qc_entropy) =
            self.collect_epoch_entropy(self.last_committed_height);
        if !block.header.justify_qc.is_genesis() {
            epoch_qc_entropy.push(block.header.justify_qc.signatures_commitment());
        }

        // Ejecutar transición atómica sobre copias y conmutar solo si state_root coincide
        let (utxo_next, staking_next, account_next, recycled_portion, new_committee_opt) = {
            let mut utxo_copy = lock_sync(&self.utxo_set).clone();
            let mut staking_copy = self.staking_pool.as_ref().map(|p| lock_sync(p).clone());
            let mut account_copy = self.account_state.as_ref().map(|a| lock_sync(a).clone());

            let (computed_root, recycled, new_comm) = Self::execute_block_transition(
                &mut utxo_copy,
                staking_copy.as_mut(),
                account_copy.as_mut(),
                block,
                self.total_emission_blocks,
                &epoch_hashes,
                &epoch_qc_entropy,
                self.max_committee_size,
            )?;

            if block.header.state_root != computed_root {
                return Err(format!(
                    "Discrepancia de state_root en bloque #{}: cabecera {}, calculado {}",
                    block.header.height, block.header.state_root, computed_root
                ));
            }

            (utxo_copy, staking_copy, account_copy, recycled, new_comm)
        };

        // Conmutar estado en memoria
        *lock_sync(&self.utxo_set) = utxo_next.clone();
        if let (Some(ref pool_arc), Some(ref updated_pool)) = (&self.staking_pool, &staking_next) {
            *lock_sync(pool_arc) = updated_pool.clone();
        }
        if let (Some(ref acc_arc), Some(ref updated_acc)) = (&self.account_state, &account_next) {
            *lock_sync(acc_arc) = updated_acc.clone();
        }

        // Limpiar evidencias ya incluidas on-chain
        if !block.equivocations.is_empty() {
            self.pending_equivocations.retain(|(v1, _)| {
                !block
                    .equivocations
                    .iter()
                    .any(|(b1, _)| b1.voter == v1.voter && b1.view == v1.view)
            });
        }

        // Remover transacciones minadas y conflictivas de la mempool
        {
            let mut mempool = lock_sync(&self.mempool);
            mempool.remove_mined_and_conflicting_transactions(block.regular_transactions());
        }

        // Persistir bloque, snapshot/WAL, staking, cuentas y metadatos
        {
            let db = lock_sync(&self.db);
            db.put_block(block)
                .map_err(|e| format!("Fallo al persistir bloque finalizado: {}", e))?;

            let h_u64 = block.header.height.as_u64();
            // Guardar snapshot completo cuando haya mutaciones de staking/unbonding o en cadencia periódica
            if h_u64 <= 10 || h_u64.is_multiple_of(100) || staking_next.is_some() {
                db.save_utxo_snapshot_at_height(&utxo_next, h_u64)
                    .map_err(|e| format!("Fallo al guardar instantánea UTXO en disco: {}", e))?;
            } else {
                db.append_utxo_wal_with_recycling(block, recycled_portion)
                    .map_err(|e| format!("Fallo al registrar bloque en WAL UTXO: {}", e))?;
            }

            if let Some(ref updated_pool) = staking_next {
                db.save_staking_pool(updated_pool)
                    .map_err(|e| format!("Fallo al guardar StakingPool en disco: {}", e))?;
            }
            if let Some(ref updated_acc) = account_next {
                if h_u64 <= 10 || h_u64.is_multiple_of(100) {
                    let _ = db.save_account_snapshot(updated_acc.accounts());
                }
            }

            let genesis_hash = db
                .load_metadata()
                .ok()
                .flatten()
                .map(|m| m.genesis_hash)
                .unwrap_or(Hash512::ZERO);

            let best_qc = best_qc_override.unwrap_or_else(|| {
                if self.engine.state.highest_qc.view >= block.header.justify_qc.view {
                    self.engine.state.highest_qc.clone()
                } else {
                    block.header.justify_qc.clone()
                }
            });
            if !best_qc.is_genesis() && best_qc.block_hash != block.block_hash() {
                if let Some(pending_high) = self.engine.state.get_block(&best_qc.block_hash) {
                    let _ = db.put_block_by_hash_only(pending_high);
                }
            }
            let meta = ChainMetadata {
                genesis_hash,
                highest_height: block.header.height,
                highest_view: block.header.view.max(best_qc.view),
                highest_qc: best_qc,
            };
            db.save_metadata(&meta)
                .map_err(|e| format!("Fallo al actualizar metadatos tras commit: {}", e))?;

            if let Some(ref policy) = self.pruning_policy {
                if policy.should_prune(block.header.height) {
                    if let Ok(report) = db.prune_blocks(block.header.height, policy) {
                        if report.pruned_count > 0 {
                            println!(
                                "  [Poda 31 Días] Bloques anteriores a #{} podados ({} bloques liberados). Cabeceras preservadas.",
                                report.pruned_before_height.as_u64(),
                                report.pruned_count
                            );
                        }
                    }
                }
            }
        }

        // Actualizar historial de entropía y comité BFT si ocurrió rotación determinista
        self.committed_epoch_hashes.push(block.block_hash());
        if !block.header.justify_qc.is_genesis() {
            self.committed_epoch_qc_entropy
                .push(block.header.justify_qc.signatures_commitment());
        }
        if let Some(new_set) = new_committee_opt {
            let epoch_str = self
                .staking_pool
                .as_ref()
                .map(|p| format!("{}", lock_sync(p).current_epoch()))
                .unwrap_or_else(|| "actual".into());
            println!(
                "  ★ [Comité BFT] Actualizado en bloque #{} (época {}): {} validadores.",
                block.header.height,
                epoch_str,
                new_set.len()
            );
            self.engine.update_validator_set(new_set);
            if let Some(ref pool_arc) = self.staking_pool {
                if lock_sync(pool_arc).schedule().is_epoch_boundary(block.header.height) {
                    self.committed_epoch_hashes.clear();
                    self.committed_epoch_qc_entropy.clear();
                }
            }
        }

        self.active_crlist.required_transactions.clear();
        self.last_committed_height = block.header.height;
        Ok(())
    }

    /// Persiste cualquier bloque que haya alcanzado finalidad irrevocable en disco.
    fn persist_committed_blocks(&mut self) -> Result<(), String> {
        let mut blocks_to_commit: Vec<Block> = self
            .engine
            .committed_blocks()
            .iter()
            .filter_map(|&h| self.engine.state.get_block(&h).cloned())
            .filter(|b| b.header.height > self.last_committed_height)
            .collect();
        blocks_to_commit.sort_by_key(|b| b.header.height);

        for block in blocks_to_commit {
            self.commit_single_block_to_state_and_disk(&block, None)?;

            let coinbase_reward = block
                .coinbase()
                .outputs
                .first()
                .map(|out| out.amount.to_string())
                .unwrap_or_else(|| "0".to_string());

            println!(
                "  [BFT Finalidad] Bloque #{} confirmado y sellado en disco | Hash: {} | Minado: {} ROTS",
                block.header.height,
                block.block_hash(),
                coinbase_reward
            );
        }
        Ok(())
    }

    /// Valida y aplica un bloque histórico durante Catch-Up exigiendo obligatoriamente:
    /// 1. Líder legítimo + firma `proposer_signature` verificada (cierra C-BFT-05).
    /// 2. `certifying_qc` válido que certifica al **propio bloque** (impide inyectar bloques punta arbitrarios).
    /// 3. `justify_qc` válido sobre el padre + `verify_merkle_root()` + vista < u64::MAX - 1.
    /// 4. Transición de estado global exacta y `state_root` coincidente.
    pub fn apply_historical_block_certified(
        &mut self,
        block: &Block,
        certifying_qc: &QuorumCertificate,
    ) -> Result<(), String> {
        if block.header.height <= self.last_committed_height {
            return Ok(());
        }
        if block.header.view.as_u64() >= u64::MAX - 1 {
            return Err("Vista de bloque histórico cercana a u64::MAX rechazada".into());
        }
        if !block.verify_merkle_root() {
            return Err(format!(
                "Estructura o raíz Merkle inválida en bloque histórico #{}",
                block.header.height
            ));
        }

        let expected_height = BlockHeight::from(self.last_committed_height.as_u64() + 1);
        if block.header.height != expected_height {
            return Err(format!(
                "Bloque fuera de secuencia: esperado {}, recibido {}",
                expected_height, block.header.height
            ));
        }

        // 1. Verificar líder esperado y firma del proponente (cierra C-BFT-05)
        let leader_verified = {
            let expected_leader = self.engine.validator_set.select_leader(block.header.view);
            if block.header.proposer == expected_leader.validator_id
                && block
                    .header
                    .verify_proposer_signature(&expected_leader.public_key)
                    .is_ok()
            {
                true
            } else if let Some(prev_set) = self
                .engine
                .active_previous_validator_set(block.header.view)
            {
                let prev_leader = prev_set.select_leader(block.header.view);
                block.header.proposer == prev_leader.validator_id
                    && block
                        .header
                        .verify_proposer_signature(&prev_leader.public_key)
                        .is_ok()
            } else {
                false
            }
        };
        if !leader_verified {
            return Err(format!(
                "Proponente o firma de proponente inválida en bloque histórico #{}",
                block.header.height
            ));
        }

        // 2. Verificar parent_hash contra cabecera previa persistida
        let prev_header = lock_sync(&self.db)
            .get_block_header_by_height(self.last_committed_height)
            .map_err(|e| {
                format!(
                    "Fallo al consultar cabecera previa en altura {}: {}",
                    self.last_committed_height, e
                )
            })?;
        let expected_parent_hash = prev_header.block_hash();
        let matches_parent = block.header.parent_hash == expected_parent_hash
            || (self.last_committed_height == BlockHeight::GENESIS
                && block.header.parent_hash.is_zero());
        if !matches_parent {
            return Err(format!(
                "Discrepancia en parent_hash para bloque #{}: esperado {}, recibido {}",
                block.header.height, expected_parent_hash, block.header.parent_hash
            ));
        }

        // 3. Verificar justify_qc (sobre el padre)
        if block.header.height > BlockHeight::GENESIS {
            if block.header.justify_qc.view >= block.header.view {
                return Err(format!(
                    "QC de justificación inválido en bloque #{}: vista QC {} >= vista bloque {}",
                    block.header.height, block.header.justify_qc.view, block.header.view
                ));
            }
            if block.header.height.as_u64() >= 2 {
                if block.header.justify_qc.is_genesis() {
                    return Err(format!(
                        "QC génesis prohibido para bloque histórico #{}",
                        block.header.height
                    ));
                }
                if block.header.parent_hash != block.header.justify_qc.block_hash {
                    return Err(format!(
                        "Discrepancia entre parent_hash y justify_qc.block_hash en bloque #{}",
                        block.header.height
                    ));
                }
                if block.header.justify_qc.height.as_u64().saturating_add(1)
                    != block.header.height.as_u64()
                {
                    return Err(format!(
                        "Altura de justify_qc no consecutiva en bloque #{}",
                        block.header.height
                    ));
                }
            }
            self.engine
                .verify_qc_with_grace(&block.header.justify_qc)
                .map_err(|e| {
                    format!(
                        "QC de justificación inválido en bloque #{}: {}",
                        block.header.height, e
                    )
                })?;
        }

        // 4. Verificar que certifying_qc certifique exactamente a ESTE bloque (cierra C-BFT-05)
        let block_hash = block.block_hash();
        if certifying_qc.is_genesis()
            || certifying_qc.block_hash != block_hash
            || certifying_qc.height != block.header.height
            || certifying_qc.view != block.header.view
        {
            return Err(format!(
                "QuorumCertificate certificador no coincide con el bloque histórico #{}",
                block.header.height
            ));
        }
        self.engine
            .verify_qc_with_grace(certifying_qc)
            .map_err(|e| {
                format!(
                    "QuorumCertificate certificador inválido para bloque histórico #{}: {}",
                    block.header.height, e
                )
            })?;

        // 5. Aplicar transición global determinista y persistir
        self.commit_single_block_to_state_and_disk(block, Some(certifying_qc.clone()))?;

        self.engine.state.add_block(block.clone());
        if self.engine.state.committed_blocks.insert(block_hash) {
            self.engine.state.committed_order.push_back(block_hash);
        }
        let _ = self.engine.safety.update_locked_qc(&block.header.justify_qc);
        if certifying_qc.view > self.engine.state.highest_qc.view {
            self.engine.state.highest_qc = certifying_qc.clone();
        }
        let target_view = block.header.view.max(certifying_qc.view);
        if target_view >= self.engine.pacemaker.current_view() {
            self.engine.pacemaker.advance_to(target_view.next());
        }

        Ok(())
    }

    /// Aplica un lote de bloques históricos verificando la cadena de QCs entre bloques consecutivos:
    /// cada `blocks[i]` queda certificado por `blocks[i + 1].header.justify_qc`, y el bloque punta
    /// `blocks[last]` NO se commitea sin QC certificador (solo se registra como propuesta observada
    /// hasta recibir su QC por consenso o el siguiente bloque hijo). Cierra C-BFT-05.
    pub fn apply_historical_batch(&mut self, blocks: &[Block]) -> Result<(usize, BlockHeight), String> {
        let mut applied = 0usize;
        let mut last_height = self.last_committed_height;

        for i in 0..blocks.len() {
            let block = &blocks[i];
            if block.header.height <= self.last_committed_height {
                continue;
            }
            if let Some(child) = blocks.get(i + 1) {
                let certifying_qc = &child.header.justify_qc;
                self.apply_historical_block_certified(block, certifying_qc)?;
                applied += 1;
                last_height = block.header.height;
            } else {
                // Bloque punta sin hijo en este lote: intentar certificarlo con un QC ya conocido en DB
                // o con `engine.state.highest_qc`; si aún no tiene QC, validarlo como propuesta observada
                // para que quede disponible en `engine.state.blocks` como padre del siguiente bloque.
                let known_qc = lock_sync(&self.db)
                    .get_qc_by_view(block.header.view)
                    .ok()
                    .filter(|qc| qc.block_hash == block.block_hash())
                    .or_else(|| {
                        if !self.engine.state.highest_qc.is_genesis()
                            && self.engine.state.highest_qc.block_hash == block.block_hash()
                        {
                            Some(self.engine.state.highest_qc.clone())
                        } else {
                            None
                        }
                    });
                if let Some(ref qc) = known_qc {
                    self.apply_historical_block_certified(block, qc)?;
                    applied += 1;
                    last_height = block.header.height;
                } else {
                    self.handle_proposal_observer(block)?;
                }
            }
        }

        Ok((applied, last_height))
    }
}

pub type SharedConsensusWorker = Arc<Mutex<ConsensusWorker>>;
