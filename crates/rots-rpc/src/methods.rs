//! Despachador y manejadores de métodos JSON-RPC para Rots.

use std::sync::{Arc, Mutex};

use rots_consensus_types::{Block, BlockHeader};
use rots_crypto_hash::{Direction, Hash512, MerkleTree512};
use rots_mempool::Mempool;
use rots_staking::StakingPool;
use rots_storage::{Database, PruningPolicy, StorageCodec, StorageError};
use rots_types::BlockHeight;
use rots_utxo::{AccountLedgerState, NullifierSet, UtxoSet};

use super::types::{JsonRpcError, JsonRpcRequest, JsonRpcResponse};

/// Tipo de función callback para difundir transacciones a la red P2P tras ser aceptadas por RPC.
pub type TxBroadcaster = Arc<dyn Fn(rots_tx::Transaction) + Send + Sync>;

/// Estado compartido accesible para el servidor RPC.
#[derive(Clone)]
pub struct RpcContext {
    pub chain_id: String,
    pub db: Arc<Mutex<Database>>,
    pub utxo_set: Arc<Mutex<UtxoSet>>,
    pub mempool: Arc<Mutex<Mempool>>,
    pub staking_pool: Arc<Mutex<StakingPool>>,
    pub tx_broadcaster: Option<TxBroadcaster>,
    pub account_state: Option<Arc<Mutex<AccountLedgerState>>>,
    pub pruning_policy: Option<PruningPolicy>,
    pub nullifier_set: Option<Arc<Mutex<NullifierSet>>>,
}

impl RpcContext {
    pub fn new(
        chain_id: String,
        db: Arc<Mutex<Database>>,
        utxo_set: Arc<Mutex<UtxoSet>>,
        mempool: Arc<Mutex<Mempool>>,
        staking_pool: Arc<Mutex<StakingPool>>,
        tx_broadcaster: Option<TxBroadcaster>,
    ) -> Self {
        Self {
            chain_id,
            db,
            utxo_set,
            mempool,
            staking_pool,
            tx_broadcaster,
            account_state: None,
            pruning_policy: None,
            nullifier_set: None,
        }
    }

    pub fn with_account_state(mut self, account_state: Arc<Mutex<AccountLedgerState>>) -> Self {
        self.account_state = Some(account_state);
        self
    }

    pub fn with_pruning_policy(mut self, pruning_policy: PruningPolicy) -> Self {
        self.pruning_policy = Some(pruning_policy);
        self
    }

    pub fn with_nullifier_set(mut self, nullifier_set: Arc<Mutex<NullifierSet>>) -> Self {
        self.nullifier_set = Some(nullifier_set);
        self
    }
}

/// Ejecutor de métodos JSON-RPC.
pub struct RpcDispatcher;

impl RpcDispatcher {
    #[inline]
    fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn dispatch(req: JsonRpcRequest, ctx: &RpcContext) -> JsonRpcResponse {
        match req.method.as_str() {
            "rots_chainId" => {
                let res = serde_json::to_string(&ctx.chain_id).unwrap_or_else(|_| "\"\"".into());
                JsonRpcResponse::success(req.id, res)
            }
            "rots_blockNumber" => {
                let db = Self::lock_unpoisoned(&ctx.db);
                let height = db
                    .load_metadata()
                    .ok()
                    .flatten()
                    .map(|m| m.highest_height.as_u64())
                    .unwrap_or(0);
                JsonRpcResponse::success(req.id, format!("{}", height))
            }
            "rots_getNetworkInfo" => {
                let height = {
                    let db = Self::lock_unpoisoned(&ctx.db);
                    db.load_metadata()
                        .ok()
                        .flatten()
                        .map(|m| m.highest_height.as_u64())
                        .unwrap_or(0)
                };
                let mempool_size = Self::lock_unpoisoned(&ctx.mempool).len();
                let (total_staked, candidates_count, committee_size, epoch) = {
                    let pool = Self::lock_unpoisoned(&ctx.staking_pool);
                    (
                        pool.total_bonded_stake().as_atomic(),
                        pool.all_candidates().len(),
                        pool.active_committee().validators().len(),
                        pool.current_epoch().as_u64(),
                    )
                };

                let chain_id_json = serde_json::to_string(&ctx.chain_id).unwrap_or_else(|_| "\"\"".into());
                let res = format!(
                    "{{\"chain_id\":{},\"block_height\":{},\"mempool_size\":{},\"total_bonded_stake\":{},\"candidates_count\":{},\"committee_size\":{},\"epoch\":{},\"crypto_signature\":\"ML-DSA-87 + Falcon-1024\",\"hash_algo\":\"BLAKE3-512\",\"consensus\":\"2-Chain HotStuff BFT\"}}",
                    chain_id_json, height, mempool_size, total_staked, candidates_count, committee_size, epoch
                );
                JsonRpcResponse::success(req.id, res)
            }
            "rots_getStakingInfo" => {
                let pool = Self::lock_unpoisoned(&ctx.staking_pool);
                let total_staked = pool.total_bonded_stake().as_atomic();
                let total_slashed = pool.total_slashed().as_atomic();
                let epoch = pool.current_epoch().as_u64();
                let committee_size = pool.active_committee().validators().len();
                let candidates: Vec<String> = pool
                    .all_candidates()
                    .into_iter()
                    .map(|c| {
                        let status_str = match c.status {
                            rots_staking::StakeStatus::Active => "active".to_string(),
                            rots_staking::StakeStatus::Unbonding { release_block } => {
                                format!("unbonding({})", release_block)
                            }
                            rots_staking::StakeStatus::Unbonded => "unbonded".to_string(),
                            rots_staking::StakeStatus::Slashed => "slashed".to_string(),
                        };
                        format!(
                            "{{\"validator_id\":\"{}\",\"bonded_allianz\":\"{}\",\"status\":\"{}\"}}",
                            c.validator_id.to_hex(),
                            c.bonded_amount.as_atomic(),
                            status_str
                        )
                    })
                    .collect();
                let res = format!(
                    "{{\"epoch\":{},\"committee_size\":{},\"total_bonded_stake\":\"{}\",\"total_slashed\":\"{}\",\"candidates\":[{}]}}",
                    epoch,
                    committee_size,
                    total_staked,
                    total_slashed,
                    candidates.join(",")
                );
                JsonRpcResponse::success(req.id, res)
            }
            "rots_getBlockByNumber" => {
                if req.params.is_empty() {
                    return JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::invalid_params("Se requiere altura de bloque (param[0])"),
                    );
                }
                let height_u64 = match Self::parse_height(&req.params[0]) {
                    Ok(h) => h,
                    Err(e) => {
                        return JsonRpcResponse::error(
                            req.id,
                            JsonRpcError::invalid_params(&e),
                        );
                    }
                };

                let include_txs = req.params.get(1).map(|p| p == "true" || p == "1").unwrap_or(true);
                let block_res = {
                    let db = Self::lock_unpoisoned(&ctx.db);
                    match db.get_block_by_height(BlockHeight::from(height_u64)) {
                        Ok(block) => Ok(Some(block)),
                        Err(StorageError::BlockPruned(_)) => {
                            Err(db.get_block_header_by_height(BlockHeight::from(height_u64)).ok())
                        }
                        Err(_) => Ok(None),
                    }
                };
                match block_res {
                    Ok(Some(block)) => {
                        let json = Self::block_to_json(&block, include_txs);
                        JsonRpcResponse::success(req.id, json)
                    }
                    Err(Some(hdr)) => {
                        let header_json = Self::header_to_json(&hdr);
                        let res = format!(
                            "{{\"pruned\":true,\"height\":{},\"header\":{},\"message\":\"Cuerpo de transacciones podado tras ventana de retención de 31 días. Cabecera criptográfica preservada permanentemente.\"}}",
                            height_u64, header_json
                        );
                        JsonRpcResponse::success(req.id, res)
                    }
                    Ok(None) | Err(None) => JsonRpcResponse::success(req.id, "null".into()),
                }
            }
            "rots_getBlockByHash" => {
                if req.params.is_empty() {
                    return JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::invalid_params("Se requiere block hash (param[0])"),
                    );
                }
                let block_hash = match Self::parse_hash512(&req.params[0]) {
                    Some(h) => h,
                    None => {
                        return JsonRpcResponse::error(
                            req.id,
                            JsonRpcError::invalid_params("Hash512 inválido"),
                        );
                    }
                };

                let include_txs = req.params.get(1).map(|p| p == "true" || p == "1").unwrap_or(true);
                let res = {
                    let db = Self::lock_unpoisoned(&ctx.db);
                    db.get_block_by_hash(&block_hash)
                };
                match res {
                    Ok(block) => {
                        let json = Self::block_to_json(&block, include_txs);
                        JsonRpcResponse::success(req.id, json)
                    }
                    Err(StorageError::BlockPruned(h)) => {
                        let res = format!(
                            "{{\"pruned\":true,\"height\":{},\"message\":\"Cuerpo de transacciones podado tras ventana de retención. Cabecera criptográfica preservada.\"}}",
                            h.as_u64()
                        );
                        JsonRpcResponse::success(req.id, res)
                    }
                    Err(_) => JsonRpcResponse::success(req.id, "null".into()),
                }
            }
            "rots_getLatestBlocks" => {
                let limit = req.params.first().and_then(|p| p.parse::<u64>().ok()).unwrap_or(10).min(50);
                if limit == 0 {
                    return JsonRpcResponse::success(req.id, "[]".into());
                }
                let highest = {
                    let db = Self::lock_unpoisoned(&ctx.db);
                    db.load_metadata()
                        .ok()
                        .flatten()
                        .map(|m| m.highest_height.as_u64())
                        .unwrap_or(0)
                };

                let start = highest.saturating_sub(limit - 1);
                let mut blocks_json = Vec::new();
                for h in (start..=highest).rev() {
                    let maybe_block = {
                        let db = Self::lock_unpoisoned(&ctx.db);
                        db.get_block_by_height(BlockHeight::from(h)).ok()
                    };
                    if let Some(block) = maybe_block {
                        blocks_json.push(Self::block_to_json(&block, false));
                    }
                }
                let res = format!("[{}]", blocks_json.join(","));
                JsonRpcResponse::success(req.id, res)
            }
            "rots_getBalance" => {
                if req.params.is_empty() {
                    return JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::invalid_params("Se requiere dirección (param[0])"),
                    );
                }
                let addr_str = &req.params[0];
                let addr = match Self::parse_hash512(addr_str) {
                    Some(a) => a,
                    None => {
                        return JsonRpcResponse::error(
                            req.id,
                            JsonRpcError::invalid_params("Dirección Hash512 inválida"),
                        );
                    }
                };

                let balance = Self::lock_unpoisoned(&ctx.utxo_set).get_balance(&addr);
                let res = format!(
                    "{{\"atomic\":{},\"formatted\":\"{}\"}}",
                    balance.as_atomic(),
                    balance
                );
                JsonRpcResponse::success(req.id, res)
            }
            "rots_getAllBalances" => {
                use std::collections::HashMap;
                let mut totals: HashMap<Hash512, u128> = HashMap::new();
                {
                    let utxo = Self::lock_unpoisoned(&ctx.utxo_set);
                    for (_outpoint, entry) in utxo.iter() {
                        if !entry.output.is_confidential() && !entry.output.amount.is_zero() {
                            *totals.entry(entry.output.recipient_pubkey_hash).or_insert(0) +=
                                entry.output.amount.as_atomic();
                        }
                    }
                }
                let mut list: Vec<(Hash512, rots_types::Amount)> = totals
                    .into_iter()
                    .filter(|(addr, amt)| !addr.is_zero() && *amt > 0)
                    .map(|(addr, amt)| (addr, rots_types::Amount::from_atomic(amt)))
                    .collect();
                list.sort_by(|a, b| b.1.as_atomic().cmp(&a.1.as_atomic()));

                let entries_json: Vec<String> = list
                    .iter()
                    .map(|(addr, amt)| {
                        format!(
                            "{{\"address\":\"{}\",\"atomic\":\"{}\",\"formatted\":\"{}\"}}",
                            addr.to_hex(),
                            amt.as_atomic(),
                            amt
                        )
                    })
                    .collect();
                let res = format!(
                    "{{\"total_wallets\":{},\"wallets\":[{}]}}",
                    entries_json.len(),
                    entries_json.join(",")
                );
                JsonRpcResponse::success(req.id, res)
            }
            "rots_getUtxos" => {
                if req.params.is_empty() {
                    return JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::invalid_params("Se requiere dirección (param[0])"),
                    );
                }
                let addr_str = &req.params[0];
                let addr = match Self::parse_hash512(addr_str) {
                    Some(a) => a,
                    None => {
                        return JsonRpcResponse::error(
                            req.id,
                            JsonRpcError::invalid_params("Dirección Hash512 inválida"),
                        );
                    }
                };

                let list = Self::lock_unpoisoned(&ctx.utxo_set).get_utxos_for_address(&addr);
                let mut json_items = Vec::new();
                for (outpoint, amount) in list {
                    let tx_id_hex = Self::hex_encode(outpoint.tx_id.as_bytes());
                    json_items.push(format!(
                        "{{\"tx_id\":\"{}\",\"index\":{},\"amount\":{},\"amount_str\":\"{}\"}}",
                        tx_id_hex, outpoint.index, amount.as_atomic(), amount.as_atomic()
                    ));
                }
                let res = format!("[{}]", json_items.join(","));
                JsonRpcResponse::success(req.id, res)
            }
            "rots_getAccountBalance" => {
                if req.params.is_empty() {
                    return JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::invalid_params("Se requiere dirección de cuenta (param[0])"),
                    );
                }
                let addr_str = &req.params[0];
                let addr = match Self::parse_hash512(addr_str) {
                    Some(a) => a,
                    None => {
                        return JsonRpcResponse::error(
                            req.id,
                            JsonRpcError::invalid_params("Dirección Hash512 inválida"),
                        );
                    }
                };
                let canonical_addr = Self::hex_encode(addr.as_bytes());

                if let Some(ref acc_state_mutex) = ctx.account_state {
                    let entry = Self::lock_unpoisoned(acc_state_mutex)
                        .get_account(&addr)
                        .copied()
                        .unwrap_or_default();
                    let res = format!(
                        "{{\"address\":\"{}\",\"balance\":{},\"formatted\":\"{}\",\"nonce\":{},\"last_updated_height\":{}}}",
                        canonical_addr,
                        entry.balance.as_atomic(),
                        entry.balance,
                        entry.sequence_nonce,
                        entry.last_updated_height.as_u64()
                    );
                    JsonRpcResponse::success(req.id, res)
                } else {
                    let res = Self::lock_unpoisoned(&ctx.db).get_account(&addr);
                    match res {
                        Ok(Some(entry)) => {
                            let res = format!(
                                "{{\"address\":\"{}\",\"balance\":{},\"formatted\":\"{}\",\"nonce\":{},\"last_updated_height\":{}}}",
                                canonical_addr,
                                entry.balance.as_atomic(),
                                entry.balance,
                                entry.sequence_nonce,
                                entry.last_updated_height.as_u64()
                            );
                            JsonRpcResponse::success(req.id, res)
                        }
                        Ok(None) => {
                            let res = format!(
                                "{{\"address\":\"{}\",\"balance\":0,\"formatted\":\"0 ROTS\",\"nonce\":0,\"last_updated_height\":0}}",
                                canonical_addr
                            );
                            JsonRpcResponse::success(req.id, res)
                        }
                        Err(_) => JsonRpcResponse::error(
                            req.id,
                            JsonRpcError::internal_error("Error interno de lectura de cuenta en almacenamiento"),
                        ),
                    }
                }
            }
            "rots_getAccountHistory" => {
                if req.params.is_empty() {
                    return JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::invalid_params("Se requiere dirección de cuenta (param[0])"),
                    );
                }
                let addr_str = &req.params[0];
                let addr = match Self::parse_hash512(addr_str) {
                    Some(a) => a,
                    None => {
                        return JsonRpcResponse::error(
                            req.id,
                            JsonRpcError::invalid_params("Dirección Hash512 inválida"),
                        );
                    }
                };
                let canonical_addr = Self::hex_encode(addr.as_bytes());
                let limit = req.params.get(1).and_then(|p| p.parse::<usize>().ok()).unwrap_or(20).min(100);

                // Liberar `ctx.db` entre lecturas de bloques para evitar contención con consenso.
                let (current_height, last_pruned_opt) = {
                    let db = Self::lock_unpoisoned(&ctx.db);
                    let cur = db
                        .load_metadata()
                        .ok()
                        .flatten()
                        .map(|m| m.highest_height.as_u64())
                        .unwrap_or(0);
                    let lp = db
                        .get_last_pruned_height()
                        .ok()
                        .flatten()
                        .map(|h| h.as_u64());
                    (cur, lp)
                };
                let last_pruned = last_pruned_opt.unwrap_or(0);
                // VULN-RPC-02: Limitar el escaneo histórico a un horizonte seguro (máx 500 bloques recientes o desde last_pruned)
                // y liberar el mutex entre bloques para prevenir inanición del consenso.
                let min_unpruned = match last_pruned_opt {
                    Some(lp) => lp.saturating_add(1),
                    None => 0,
                };
                let scan_start = min_unpruned.max(current_height.saturating_sub(500));

                let mut tx_history = Vec::new();
                for h in (scan_start..=current_height).rev() {
                    if tx_history.len() >= limit {
                        break;
                    }
                    let maybe_block = {
                        let db = Self::lock_unpoisoned(&ctx.db);
                        db.get_block_by_height(BlockHeight::from(h)).ok()
                    };
                    if let Some(block) = maybe_block {
                        for tx in &block.transactions {
                            let tx_id = Self::hex_encode(tx.tx_id().as_bytes());
                            let mut incoming_amount = 0u128;
                            let mut outgoing_amount = 0u128;

                            for out in &tx.outputs {
                                if out.recipient_pubkey_hash == addr {
                                    incoming_amount = incoming_amount.saturating_add(out.amount.as_atomic());
                                }
                            }

                            let is_sender = tx.inputs.iter().any(|inp| {
                                !inp.public_key.is_empty() && rots_crypto_hash::hash512(&inp.public_key) == addr
                            });

                            if is_sender {
                                for out in &tx.outputs {
                                    if out.recipient_pubkey_hash != addr {
                                        outgoing_amount = outgoing_amount.saturating_add(out.amount.as_atomic());
                                    }
                                }
                            }

                            if incoming_amount > 0 || is_sender {
                                tx_history.push(format!(
                                    "{{\"tx_id\":\"{}\",\"height\":{},\"timestamp\":{},\"incoming\":{},\"outgoing\":{}}}",
                                    tx_id, h, block.header.timestamp, incoming_amount, outgoing_amount
                                ));
                                if tx_history.len() >= limit {
                                    break;
                                }
                            }
                        }
                    }
                }

                let res = format!(
                    "{{\"address\":\"{}\",\"scan_range\":{{\"from_height\":{},\"to_height\":{}}},\"last_pruned_height\":{},\"transactions\":[{}]}}",
                    canonical_addr, scan_start, current_height, last_pruned, tx_history.join(",")
                );
                JsonRpcResponse::success(req.id, res)
            }
            "rots_getPruningStatus" => {
                let (current_height, last_pruned) = {
                    let db = Self::lock_unpoisoned(&ctx.db);
                    let cur = db
                        .load_metadata()
                        .ok()
                        .flatten()
                        .map(|m| m.highest_height.as_u64())
                        .unwrap_or(0);
                    let lp = db
                        .get_last_pruned_height()
                        .ok()
                        .flatten()
                        .map(|h| h.as_u64())
                        .unwrap_or(0);
                    (cur, lp)
                };
                let policy = ctx.pruning_policy.unwrap_or(rots_storage::PruningPolicy::new_31_days());
                let is_pruned = !policy.is_archival;
                let blocks_per_day = rots_storage::BLOCKS_PER_DAY.max(1);
                let retention_days = if is_pruned { policy.retention_blocks / blocks_per_day } else { 0 };
                let retained_blocks = if current_height >= last_pruned {
                    current_height - last_pruned
                } else {
                    current_height
                };

                let res = format!(
                    "{{\"pruning_enabled\":{},\"is_archival\":{},\"retention_days\":{},\"retention_blocks\":{},\"current_height\":{},\"last_pruned_height\":{},\"retained_blocks\":{},\"headers_permanently_preserved\":true}}",
                    is_pruned,
                    policy.is_archival,
                    retention_days,
                    policy.retention_blocks,
                    current_height,
                    last_pruned,
                    retained_blocks
                );
                JsonRpcResponse::success(req.id, res)
            }
            "rots_checkNullifiers" => {
                if req.params.is_empty() {
                    return JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::invalid_params("Se requiere lista de Nullifiers en hex (param[0])"),
                    );
                }
                let nullifiers_json = &req.params[0];
                let hex_list: Vec<String> = if let Ok(arr) = serde_json::from_str::<Vec<String>>(nullifiers_json) {
                    arr
                } else {
                    nullifiers_json.split(',').map(|s| s.trim().to_string()).collect()
                };

                const MAX_NULLIFIERS_PER_QUERY: usize = 1_000;
                if hex_list.len() > MAX_NULLIFIERS_PER_QUERY {
                    return JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::invalid_params(
                            "Máximo 1000 nullifiers permitidos por consulta en rots_checkNullifiers",
                        ),
                    );
                }

                let nullifier_set_lock = ctx.nullifier_set.as_ref().map(|s| Self::lock_unpoisoned(s));
                let utxo_lock = if nullifier_set_lock.is_none() {
                    Some(Self::lock_unpoisoned(&ctx.utxo_set))
                } else {
                    None
                };
                let mut results = Vec::new();

                for hex_str in hex_list {
                    let clean = hex_str
                        .trim()
                        .strip_prefix("0x")
                        .or_else(|| hex_str.trim().strip_prefix("0X"))
                        .unwrap_or_else(|| hex_str.trim());
                    if clean.is_empty() {
                        continue;
                    }
                    if let Ok(bytes) = Self::hex_decode(clean) {
                        if bytes.len() == 64 {
                            let mut arr = [0u8; 64];
                            arr.copy_from_slice(&bytes);
                            let nullifier = rots_crypto_zk::PqcNullifier::from_bytes(arr);
                            let is_spent = if let Some(ref ns) = nullifier_set_lock {
                                ns.is_spent(&nullifier)
                            } else if let Some(ref utxo) = utxo_lock {
                                utxo.nullifier_set().is_spent(&nullifier)
                            } else {
                                false
                            };

                            results.push(format!(
                                "{{\"nullifier\":\"{}\",\"spent\":{}}}",
                                Self::hex_encode(&arr),
                                is_spent
                            ));
                        }
                    }
                }

                let res = format!("[{}]", results.join(","));
                JsonRpcResponse::success(req.id, res)
            }
            "rots_getStakeInfo" => {
                let pool = Self::lock_unpoisoned(&ctx.staking_pool);
                let total = pool.total_bonded_stake();
                let candidates = pool.all_candidates();
                let active_committee = pool.active_committee();

                let res = format!(
                    "{{\"total_staked\":{},\"candidates_count\":{},\"active_committee_size\":{},\"epoch\":{}}}",
                    total.as_atomic(),
                    candidates.len(),
                    active_committee.validators().len(),
                    pool.current_epoch().as_u64()
                );
                JsonRpcResponse::success(req.id, res)
            }
            "rots_getEpochInfo" => {
                let pool = Self::lock_unpoisoned(&ctx.staking_pool);
                let epoch = pool.current_epoch().as_u64();
                let res = format!("{{\"current_epoch\":{},\"status\":\"Active\"}}", epoch);
                JsonRpcResponse::success(req.id, res)
            }
            "rots_getCandidates" => {
                let pool = Self::lock_unpoisoned(&ctx.staking_pool);
                let candidates = pool.all_candidates();
                let mut json_items = Vec::with_capacity(candidates.len());
                for c in &candidates {
                    json_items.push(format!(
                        "{{\"validator_id\":\"{}\",\"bonded_amount\":{},\"registered_at_block\":{},\"eligible\":{}}}",
                        c.validator_id,
                        c.bonded_amount.as_atomic(),
                        c.registered_at_block,
                        c.is_eligible()
                    ));
                }
                let res = format!("[{}]", json_items.join(","));
                JsonRpcResponse::success(req.id, res)
            }
            "rots_registerCandidate" => {
                // VULN-RPC-01 / VULN-18: Prohibir mutación directa no autenticada vía RPC.
                // Todo alta de validador debe originarse mediante una transacción on-chain dirigida a la reserva de staking.
                let reserve = rots_staking::staking_reserve_address();
                let min_stake = rots_staking::MINIMUM_VALIDATOR_STAKE;
                let instructions = format!(
                    "Operación rechazada: El registro de candidatos a validador no admite mutación directa vía RPC. Debe emitirse mediante una transacción on-chain enviando al menos 10.000 ROTS ({} Allianz) a la dirección de reserva de staking '{}' a través de rots_sendRawTransaction.",
                    min_stake.as_atomic(),
                    reserve
                );
                JsonRpcResponse::error(
                    req.id,
                    JsonRpcError::invalid_params(&instructions),
                )
            }
            "rots_addStake" => {
                // VULN-RPC-01 / VULN-18: Prohibir mutación directa no autenticada vía RPC.
                let reserve = rots_staking::staking_reserve_address();
                let instructions = format!(
                    "Operación rechazada: El incremento de stake requiere una transacción on-chain enviando fondos a la dirección de reserva de staking '{}' a través de rots_sendRawTransaction.",
                    reserve
                );
                JsonRpcResponse::error(
                    req.id,
                    JsonRpcError::invalid_params(&instructions),
                )
            }
            "rots_sendRawTransaction" => {
                if req.params.is_empty() {
                    return JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::invalid_params("Se requiere transacción serializada en hex"),
                    );
                }
                let hex_str = &req.params[0];
                let tx_bytes = match Self::hex_decode(hex_str) {
                    Ok(b) => b,
                    Err(e) => {
                        return JsonRpcResponse::error(
                            req.id,
                            JsonRpcError::invalid_params(&format!("Hex inválido: {}", e)),
                        );
                    }
                };

                let tx = match StorageCodec::decode_transaction(&tx_bytes) {
                    Ok((t, consumed)) if consumed == tx_bytes.len() => t,
                    Ok(_) => {
                        return JsonRpcResponse::error(
                            req.id,
                            JsonRpcError::invalid_params("Transacción inválida: contiene bytes residuales no consumidos"),
                        );
                    }
                    Err(e) => {
                        return JsonRpcResponse::error(
                            req.id,
                            JsonRpcError::invalid_params(&format!("Transacción inválida: {}", e)),
                        );
                    }
                };

                let tx_id = tx.tx_id();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                // 1. Leer altura de bloque de la base de datos de forma aislada
                let height = {
                    let db = Self::lock_unpoisoned(&ctx.db);
                    db.load_metadata()
                        .ok()
                        .flatten()
                        .map(|m| m.highest_height)
                        .unwrap_or(BlockHeight::GENESIS)
                };

                // 2. Adquirir cerrojos siguiendo el orden canónico estricto: utxo_set -> mempool
                let utxo = Self::lock_unpoisoned(&ctx.utxo_set);
                let mut mempool = Self::lock_unpoisoned(&ctx.mempool);

                let tx_clone = tx.clone();
                match mempool.insert(tx, &utxo, height, now) {
                    Ok(_) => {
                        if let Some(ref broadcaster) = ctx.tx_broadcaster {
                            broadcaster(tx_clone);
                        }
                        JsonRpcResponse::success(req.id, format!("\"{}\"", tx_id))
                    }
                    Err(e) => JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::internal_error(&format!("Mempool rechazada: {}", e)),
                    ),
                }
            }
            "rots_getLightProof" => Self::handle_get_light_proof(req, ctx),
            other => JsonRpcResponse::error(req.id, JsonRpcError::method_not_found(other)),
        }
    }

    fn handle_get_light_proof(req: JsonRpcRequest, ctx: &RpcContext) -> JsonRpcResponse {
        if req.params.is_empty() {
            return JsonRpcResponse::error(
                req.id,
                JsonRpcError::invalid_params("Se requiere altura o tx_id en param[0]"),
            );
        }

        // Soltar `ctx.db` entre lecturas de bloques y antes de construir `MerkleTree512` y JSON.
        let (block, target_tx_id): (Block, Option<Hash512>) =
            if let Ok(height_u64) = Self::parse_height(&req.params[0]) {
                let block = {
                    let db = Self::lock_unpoisoned(&ctx.db);
                    db.get_block_by_height(BlockHeight::from(height_u64))
                };
                let block = match block {
                    Ok(b) => b,
                    Err(e) => {
                        return JsonRpcResponse::error(
                            req.id,
                            JsonRpcError::internal_error(&format!(
                                "No se pudo cargar bloque #{}: {}",
                                height_u64, e
                            )),
                        );
                    }
                };
                let opt_tx = if let Some(p1) = req.params.get(1) {
                    match Self::parse_hash512(p1) {
                        Some(h) => Some(h),
                        None => {
                            return JsonRpcResponse::error(
                                req.id,
                                JsonRpcError::invalid_params("tx_id inválido en param[1]"),
                            );
                        }
                    }
                } else {
                    None
                };
                (block, opt_tx)
            } else if let Some(tx_hash) = Self::parse_hash512(&req.params[0]) {
                let latest = {
                    let db = Self::lock_unpoisoned(&ctx.db);
                    db.load_metadata()
                        .ok()
                        .flatten()
                        .map(|m| m.highest_height.as_u64())
                        .unwrap_or(0)
                };
                let mut found: Option<Block> = None;
                let min_h = latest.saturating_sub(200);
                for h in (min_h..=latest).rev() {
                    let maybe_block = {
                        let db = Self::lock_unpoisoned(&ctx.db);
                        db.get_block_by_height(BlockHeight::new(h)).ok()
                    };
                    if let Some(b) = maybe_block {
                        if b.transactions.iter().any(|tx| tx.tx_id() == tx_hash) {
                            found = Some(b);
                            break;
                        }
                    }
                }
                match found {
                    Some(b) => (b, Some(tx_hash)),
                    None => {
                        return JsonRpcResponse::error(
                            req.id,
                            JsonRpcError::invalid_params("Transacción no encontrada en bloques recientes"),
                        );
                    }
                }
            } else {
                return JsonRpcResponse::error(
                    req.id,
                    JsonRpcError::invalid_params("param[0] debe ser altura o tx_id Hash512"),
                );
            };

        let tx_ids: Vec<Hash512> = block.transactions.iter().map(|t| t.tx_id()).collect();
        let tx_index = match target_tx_id {
            Some(target) => match tx_ids.iter().position(|id| *id == target) {
                Some(idx) => idx,
                None => {
                    return JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::invalid_params("tx_id no pertenece al bloque indicado"),
                    );
                }
            },
            None => 0,
        };

        let tree = match MerkleTree512::from_leaves(&tx_ids) {
            Ok(t) => t,
            Err(e) => {
                return JsonRpcResponse::error(
                    req.id,
                    JsonRpcError::internal_error(&format!("Error Merkle: {}", e)),
                );
            }
        };
        let proof = match tree.generate_proof(tx_index) {
            Ok(p) => p,
            Err(e) => {
                return JsonRpcResponse::error(
                    req.id,
                    JsonRpcError::internal_error(&format!("Error generando prueba: {}", e)),
                );
            }
        };

        let steps_json: Vec<String> = proof
            .steps
            .iter()
            .map(|step| {
                let dir = match step.direction {
                    Direction::Left => "left",
                    Direction::Right => "right",
                    Direction::Promoted => "promoted",
                };
                format!(
                    "{{\"direction\":\"{}\",\"sibling_hash\":\"{}\"}}",
                    dir,
                    Self::hex_encode(step.sibling_hash.as_bytes())
                )
            })
            .collect();

        let tx_id_hex = Self::hex_encode(tx_ids[tx_index].as_bytes());
        let merkle_root_hex = Self::hex_encode(block.header.tx_merkle_root.as_bytes());
        let header_json = Self::header_to_json(&block.header);

        let res = format!(
            "{{\"header\":{},\"tx_id\":\"{}\",\"tx_index\":{},\"total_leaves\":{},\"tx_merkle_root\":\"{}\",\"proof_steps\":[{}]}}",
            header_json,
            tx_id_hex,
            proof.leaf_index,
            proof.total_leaves,
            merkle_root_hex,
            steps_json.join(",")
        );
        JsonRpcResponse::success(req.id, res)
    }

    fn block_to_json(block: &Block, include_txs: bool) -> String {
        let block_hash = Self::hex_encode(block.block_hash().as_bytes());
        let parent_hash = Self::hex_encode(block.header.parent_hash.as_bytes());
        let proposer = Self::hex_encode(block.header.proposer.as_bytes());
        let tx_root = Self::hex_encode(block.header.tx_merkle_root.as_bytes());
        let state_root = Self::hex_encode(block.header.state_root.as_bytes());

        let mut txs_json = Vec::new();
        if include_txs {
            for tx in &block.transactions {
                let tx_id = Self::hex_encode(tx.tx_id().as_bytes());
                let is_cb = tx.is_coinbase();
                let mut outputs_json = Vec::new();
                for out in &tx.outputs {
                    let recipient = Self::hex_encode(out.recipient_pubkey_hash.as_bytes());
                    outputs_json.push(format!(
                        "{{\"recipient\":\"{}\",\"amount\":{},\"formatted\":\"{}\"}}",
                        recipient, out.amount.as_atomic(), out.amount
                    ));
                }
                txs_json.push(format!(
                    "{{\"tx_id\":\"{}\",\"is_coinbase\":{},\"inputs_count\":{},\"outputs\":[{}]}}",
                    tx_id, is_cb, tx.inputs.len(), outputs_json.join(",")
                ));
            }
        } else {
            for tx in &block.transactions {
                let tx_id = Self::hex_encode(tx.tx_id().as_bytes());
                txs_json.push(format!("\"{}\"", tx_id));
            }
        }

        format!(
            "{{\"block_hash\":\"{}\",\"parent_hash\":\"{}\",\"height\":{},\"view\":{},\"timestamp\":{},\"proposer\":\"{}\",\"tx_merkle_root\":\"{}\",\"state_root\":\"{}\",\"tx_count\":{},\"transactions\":[{}]}}",
            block_hash,
            parent_hash,
            block.header.height.as_u64(),
            block.header.view.as_u64(),
            block.header.timestamp,
            proposer,
            tx_root,
            state_root,
            block.transactions.len(),
            txs_json.join(",")
        )
    }

    fn header_to_json(header: &BlockHeader) -> String {
        let block_hash = Self::hex_encode(header.block_hash().as_bytes());
        let parent_hash = Self::hex_encode(header.parent_hash.as_bytes());
        let proposer = Self::hex_encode(header.proposer.as_bytes());
        let tx_root = Self::hex_encode(header.tx_merkle_root.as_bytes());
        let state_root = Self::hex_encode(header.state_root.as_bytes());
        format!(
            "{{\"block_hash\":\"{}\",\"parent_hash\":\"{}\",\"height\":{},\"view\":{},\"timestamp\":{},\"proposer\":\"{}\",\"tx_merkle_root\":\"{}\",\"state_root\":\"{}\"}}",
            block_hash,
            parent_hash,
            header.height.as_u64(),
            header.view.as_u64(),
            header.timestamp,
            proposer,
            tx_root,
            state_root
        )
    }

    fn parse_height(s: &str) -> Result<u64, String> {
        let clean = s.trim();
        if let Some(hex_digits) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
            if hex_digits.is_empty() || !hex_digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("Altura hex inválida".into());
            }
            u64::from_str_radix(hex_digits, 16)
                .map_err(|e| format!("Altura hex inválida: {}", e))
        } else {
            if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_digit()) {
                return Err("Altura decimal inválida".into());
            }
            clean
                .parse::<u64>()
                .map_err(|e| format!("Altura decimal inválida: {}", e))
        }
    }

    fn parse_hash512(s: &str) -> Option<Hash512> {
        Hash512::parse_address(s).ok()
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
        let trimmed = s.trim();
        let clean = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        // VULN-RPC-03: Prevenir reserva de memoria desmedida (máximo 4 MB hex = 2 MB de carga útil)
        const MAX_HEX_STR_LEN: usize = 4_194_304;
        if clean.len() > MAX_HEX_STR_LEN {
            return Err("Longitud hexadecimal excede el límite máximo permitido (2 MB)".into());
        }
        if !clean.is_ascii() || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Carácter hexadecimal inválido".into());
        }
        if !clean.len().is_multiple_of(2) {
            return Err("Longitud impar".into());
        }
        let mut bytes = Vec::with_capacity(clean.len() / 2);
        for i in (0..clean.len()).step_by(2) {
            let chunk = &clean[i..i + 2];
            let byte = u8::from_str_radix(chunk, 16)
                .map_err(|e| format!("Carácter hexadecimal inválido '{}': {}", chunk, e))?;
            bytes.push(byte);
        }
        Ok(bytes)
    }
}
