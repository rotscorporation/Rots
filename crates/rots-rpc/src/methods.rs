//! Despachador y manejadores de métodos JSON-RPC para Rots.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, RwLock};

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

/// Mapa multi-shard sincronizado de pares `(UtxoSet, Mempool)` indexado por `shard_id: u16` (CRIT-04).
pub type ShardStateMap = Arc<RwLock<BTreeMap<u16, (Arc<Mutex<UtxoSet>>, Arc<Mutex<Mempool>>)>>>;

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
    pub active_shards: Arc<AtomicU16>,
    pub shard_states: ShardStateMap,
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
        let mut initial = BTreeMap::new();
        initial.insert(0u16, (Arc::clone(&utxo_set), Arc::clone(&mempool)));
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
            active_shards: Arc::new(AtomicU16::new(1)),
            shard_states: Arc::new(RwLock::new(initial)),
        }
    }

    pub fn with_active_shards(mut self, active_shards: Arc<AtomicU16>) -> Self {
        self.active_shards = active_shards;
        self
    }

    pub fn with_shard_states(mut self, shard_states: ShardStateMap) -> Self {
        self.shard_states = shard_states;
        self
    }

    /// Resuelve el `UtxoSet` correspondiente al `shard_id` (fallback seguro a Shard 0).
    pub fn utxo_for_shard(&self, shard_id: u16) -> Arc<Mutex<UtxoSet>> {
        if let Ok(map) = self.shard_states.read() {
            if let Some((u, _)) = map.get(&shard_id) {
                return Arc::clone(u);
            }
        }
        Arc::clone(&self.utxo_set)
    }

    /// Resuelve el par `(UtxoSet, Mempool)` correspondiente al `shard_id` (fallback seguro a Shard 0).
    pub fn shard_pair(&self, shard_id: u16) -> (Arc<Mutex<UtxoSet>>, Arc<Mutex<Mempool>>) {
        if let Ok(map) = self.shard_states.read() {
            if let Some((u, m)) = map.get(&shard_id) {
                return (Arc::clone(u), Arc::clone(m));
            }
        }
        (Arc::clone(&self.utxo_set), Arc::clone(&self.mempool))
    }

    /// Retorna todos los `UtxoSet` de shards activos para consultas globales (`rots_getAllBalances`).
    pub fn all_utxo_sets(&self) -> Vec<Arc<Mutex<UtxoSet>>> {
        if let Ok(map) = self.shard_states.read() {
            if !map.is_empty() {
                return map.values().map(|(u, _)| Arc::clone(u)).collect();
            }
        }
        vec![Arc::clone(&self.utxo_set)]
    }

    /// Suma el tamaño de mempool en todos los shards activos.
    /// AUD8-B03: Clona los Arc<Mutex<Mempool>> y suelta el read-lock de shard_states
    /// antes de adquirir los locks individuales de cada mempool.
    pub fn total_mempool_len(&self) -> usize {
        let mempools: Vec<Arc<Mutex<Mempool>>> = {
            if let Ok(map) = self.shard_states.read() {
                if !map.is_empty() {
                    map.values().map(|(_, m)| Arc::clone(m)).collect()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            }
        };
        if !mempools.is_empty() {
            return mempools
                .into_iter()
                .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()).len())
                .sum();
        }
        self.mempool.lock().unwrap_or_else(|e| e.into_inner()).len()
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
                let mempool_size = ctx.total_mempool_len();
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
                let active_shards = ctx.active_shards.load(Ordering::Relaxed).max(1);
                let res = format!(
                    "{{\"chain_id\":{},\"block_height\":{},\"mempool_size\":{},\"total_bonded_stake\":{},\"candidates_count\":{},\"committee_size\":{},\"epoch\":{},\"active_shards\":{},\"crypto_signature\":\"ML-DSA-87 + Falcon-1024\",\"hash_algo\":\"BLAKE3-512\",\"consensus\":\"2-Chain HotStuff BFT\"}}",
                    chain_id_json, height, mempool_size, total_staked, candidates_count, committee_size, epoch, active_shards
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

                let active_shards = ctx.active_shards.load(Ordering::Relaxed).max(1);
                let target_shard = if active_shards > 1 {
                    rots_utxo::shard_of_address(&addr, active_shards).as_u16()
                } else {
                    0
                };
                let target_utxo = ctx.utxo_for_shard(target_shard);
                let balance = Self::lock_unpoisoned(&target_utxo).get_balance(&addr);
                let res = format!(
                    "{{\"atomic\":{},\"formatted\":\"{}\"}}",
                    balance.as_atomic(),
                    balance
                );
                JsonRpcResponse::success(req.id, res)
            }
            "rots_getAllBalances" => {
                // Paginación obligatoria y acotada para evitar DoS de memoria/CPU y contención de `utxo_set` (AUD4-A09)
                const MAX_BALANCES_PAGE_LIMIT: usize = 100;
                const MAX_SCANNED_UTXOS: usize = 100_000;
                let offset = req
                    .params
                    .first()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let limit = req
                    .params
                    .get(1)
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(MAX_BALANCES_PAGE_LIMIT)
                    .min(MAX_BALANCES_PAGE_LIMIT);

                use std::collections::HashMap;
                let mut totals: HashMap<Hash512, u128> = HashMap::new();
                let mut scanned: usize = 0;
                for shard_utxo in ctx.all_utxo_sets() {
                    if scanned >= MAX_SCANNED_UTXOS {
                        break;
                    }
                    let remaining = MAX_SCANNED_UTXOS - scanned;
                    let utxo = Self::lock_unpoisoned(&shard_utxo);
                    for (_outpoint, entry) in utxo.iter().take(remaining) {
                        scanned += 1;
                        if !entry.output.is_confidential() && !entry.output.amount.is_zero() {
                            let acc = totals.entry(entry.output.recipient_pubkey_hash).or_insert(0);
                            *acc = acc.saturating_add(entry.output.amount.as_atomic());
                        }
                    }
                }
                let mut list: Vec<(Hash512, rots_types::Amount)> = totals
                    .into_iter()
                    .filter(|(addr, amt)| !addr.is_zero() && *amt > 0)
                    .map(|(addr, amt)| (addr, rots_types::Amount::from_atomic(amt)))
                    .collect();
                list.sort_by(|a, b| b.1.as_atomic().cmp(&a.1.as_atomic()));
                let total_wallets = list.len();

                let entries_json: Vec<String> = list
                    .iter()
                    .skip(offset)
                    .take(limit)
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
                    "{{\"total_wallets\":{},\"offset\":{},\"limit\":{},\"wallets\":[{}]}}",
                    total_wallets,
                    offset,
                    limit,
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

                // R2-A14 / CRIT-04: Consultar el shard propietario de `addr`, acotar resultados (máx 500) y liberar el lock antes de serializar JSON
                const MAX_RPC_UTXOS_PER_CALL: usize = 500;
                let active_shards = ctx.active_shards.load(Ordering::Relaxed).max(1);
                let target_shard = if active_shards > 1 {
                    rots_utxo::shard_of_address(&addr, active_shards).as_u16()
                } else {
                    0
                };
                let target_utxo = ctx.utxo_for_shard(target_shard);
                let list: Vec<_> = {
                    let utxo = Self::lock_unpoisoned(&target_utxo);
                    utxo.get_utxos_for_address(&addr)
                        .into_iter()
                        .take(MAX_RPC_UTXOS_PER_CALL)
                        .collect()
                };
                let mut json_items = Vec::new();
                for (outpoint, amount) in list {
                    let tx_id_hex = Self::hex_encode(outpoint.tx_id.as_bytes());
                    json_items.push(format!(
                        "{{\"tx_id\":\"{}\",\"index\":{},\"amount\":{},\"amount_str\":\"{}\",\"shard_id\":{}}}",
                        tx_id_hex, outpoint.index, amount.as_atomic(), amount.as_atomic(), target_shard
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
                const MAX_NULLIFIERS_PER_QUERY: usize = 1_000;
                const MAX_NULLIFIERS_PARAM_BYTES: usize = MAX_NULLIFIERS_PER_QUERY * 140;
                let nullifiers_json = &req.params[0];
                // AUD5-A06: Rechazar payloads sobredimensionados antes de deserializar o dividir por comas (anti-OOM).
                if nullifiers_json.len() > MAX_NULLIFIERS_PARAM_BYTES {
                    return JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::invalid_params(
                            "Parámetro de nullifiers excede el tamaño máximo permitido",
                        ),
                    );
                }
                let hex_list: Vec<String> = if let Ok(arr) = serde_json::from_str::<Vec<String>>(nullifiers_json) {
                    arr
                } else {
                    nullifiers_json
                        .split(',')
                        .take(MAX_NULLIFIERS_PER_QUERY + 1)
                        .map(|s| s.trim().to_string())
                        .collect()
                };

                if hex_list.len() > MAX_NULLIFIERS_PER_QUERY {
                    return JsonRpcResponse::error(
                        req.id,
                        JsonRpcError::invalid_params(
                            "Máximo 1000 nullifiers permitidos por consulta en rots_checkNullifiers",
                        ),
                    );
                }

                // ALTA-09: Validar longitud exacta (128 hex = 64B) y decodificar TODOS los nullifiers
                // ANTES de adquirir `Mutex<UtxoSet>` para minimizar contención con `ConsensusWorker`.
                let mut parsed_nullifiers: Vec<([u8; 64], rots_crypto_zk::PqcNullifier)> =
                    Vec::with_capacity(hex_list.len());
                for hex_str in hex_list {
                    let clean = hex_str
                        .trim()
                        .strip_prefix("0x")
                        .or_else(|| hex_str.trim().strip_prefix("0X"))
                        .unwrap_or_else(|| hex_str.trim());
                    if clean.len() != 128 {
                        continue;
                    }
                    if let Ok(bytes) = Self::hex_decode(clean) {
                        if bytes.len() == 64 {
                            let mut arr = [0u8; 64];
                            arr.copy_from_slice(&bytes);
                            let nullifier = rots_crypto_zk::PqcNullifier::from_bytes(arr);
                            parsed_nullifiers.push((arr, nullifier));
                        }
                    }
                }

                let spent_flags: Vec<bool> = if let Some(ref ns_arc) = ctx.nullifier_set {
                    let ns = Self::lock_unpoisoned(ns_arc);
                    parsed_nullifiers
                        .iter()
                        .map(|(_, nf)| ns.is_spent(nf))
                        .collect()
                } else {
                    let utxo = Self::lock_unpoisoned(&ctx.utxo_set);
                    parsed_nullifiers
                        .iter()
                        .map(|(_, nf)| utxo.nullifier_set().is_spent(nf))
                        .collect()
                };

                let mut results = Vec::with_capacity(parsed_nullifiers.len());
                for ((arr, _), is_spent) in parsed_nullifiers.into_iter().zip(spent_flags.into_iter()) {
                    results.push(format!(
                        "{{\"nullifier\":\"{}\",\"spent\":{}}}",
                        Self::hex_encode(&arr),
                        is_spent
                    ));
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

                // A-14 / MED-06 / M-04 / AUD18-A05: Validar depósito/unbond de staking con paridad 1:1 con ConsensusWorker
                {
                    let reserve_addr = rots_staking::staking_reserve_address();
                    let unbond_addr = rots_staking::staking_unbond_address();
                    let active_shards_chk = ctx.active_shards.load(Ordering::Relaxed).max(1);
                    let pool = Self::lock_unpoisoned(&ctx.staking_pool);
                    for out in &tx.outputs {
                        if active_shards_chk > 1 && out.recipient_pubkey_hash == reserve_addr {
                            let Some(first_inp) = tx.inputs.first().filter(|i| !i.public_key.is_empty()) else {
                                return JsonRpcResponse::error(
                                    req.id,
                                    JsonRpcError::internal_error(
                                        "Operación de staking en modo multi-shard sin entrada/clave pública rechazada",
                                    ),
                                );
                            };
                            let sender_addr = rots_crypto_hash::hash512(&first_inp.public_key);
                            if !rots_utxo::shard_of_address(&sender_addr, active_shards_chk).is_beacon() {
                                return JsonRpcResponse::error(
                                    req.id,
                                    JsonRpcError::internal_error(
                                        "Operaciones de staking en modo multi-shard solo se permiten desde direcciones de Shard 0",
                                    ),
                                );
                            }
                        }
                        if out.recipient_pubkey_hash == unbond_addr {
                            if out.is_confidential() || out.amount.is_zero() {
                                return JsonRpcResponse::error(
                                    req.id,
                                    JsonRpcError::internal_error(
                                        "Operación de unbonding confidencial o con monto cero rechazada",
                                    ),
                                );
                            }
                            let Some(first_inp) = tx.inputs.first().filter(|i| !i.public_key.is_empty()) else {
                                return JsonRpcResponse::error(
                                    req.id,
                                    JsonRpcError::internal_error(
                                        "Operación de unbonding sin entrada o sin clave pública rechazazada",
                                    ),
                                );
                            };
                            let sender_addr = rots_crypto_hash::hash512(&first_inp.public_key);
                            let allowed_unbond = pool.get_candidate(&sender_addr).is_some()
                                || pool
                                    .all_delegations()
                                    .iter()
                                    .any(|d| d.delegator == sender_addr && !d.amount.is_zero());
                            if !allowed_unbond {
                                return JsonRpcResponse::error(
                                    req.id,
                                    JsonRpcError::internal_error(
                                        "Operación de unbonding rechazada: la dirección no es candidato registrado ni tiene delegaciones activas",
                                    ),
                                );
                            }
                        }
                        if out.recipient_pubkey_hash == reserve_addr {
                            if out.is_confidential() || out.amount.is_zero() {
                                return JsonRpcResponse::error(
                                    req.id,
                                    JsonRpcError::internal_error(
                                        "Depósito de staking confidencial o con monto cero rechazado",
                                    ),
                                );
                            }
                            let Some(first_inp) = tx.inputs.first().filter(|i| !i.public_key.is_empty()) else {
                                return JsonRpcResponse::error(
                                    req.id,
                                    JsonRpcError::internal_error(
                                        "Depósito de staking sin entrada o sin clave pública rechazado",
                                    ),
                                );
                            };
                            if let Err(e) = pool.validate_stake_deposit(
                                &first_inp.public_key,
                                out.amount,
                            ) {
                                return JsonRpcResponse::error(
                                    req.id,
                                    JsonRpcError::internal_error(&format!(
                                        "Depósito de staking inválido: {}",
                                        e
                                    )),
                                );
                            }
                        }
                    }
                }

                // 2. Resolver el shard propietario y desacoplar la verificación criptográfica PQC/STARK
                // FUERA de `Mutex<UtxoSet>` y `Mutex<Mempool>` para evitar inanición del consenso BFT (ALTA-04 / CRIT-04).
                let tx_clone = tx.clone();
                let active_shards = ctx.active_shards.load(Ordering::Relaxed).max(1);
                let target_shard_id = if active_shards > 1
                    && !tx.is_confidential()
                    && !tx.inputs.iter().any(|i| i.is_confidential())
                {
                    tx.inputs
                        .first()
                        .filter(|i| !i.public_key.is_empty())
                        .map(|i| {
                            let addr = rots_crypto_hash::hash512(&i.public_key);
                            rots_utxo::shard_of_address(&addr, active_shards).as_u16()
                        })
                        .unwrap_or(0)
                } else {
                    0
                };
                let (target_utxo_arc, target_mempool_arc) = ctx.shard_pair(target_shard_id);

                // 2a. AUD-A04: Extraer contexto ligero O(|inputs|) bajo lock de microsegundos sin clonar UtxoSet
                let snapshot_for_verify = {
                    let utxo = Self::lock_unpoisoned(&target_utxo_arc);
                    utxo.build_tx_verify_snapshot(&tx)
                        .map_err(|e| format!("Transacción rechazada: {e}"))
                };

                // 2b. Ejecutar verificación PQC/STARK pesada con CERO locks retenidos
                let verified_fee_res = snapshot_for_verify.and_then(|snap| {
                    UtxoSet::validate_transaction_with_snapshot(
                        &snap,
                        &tx,
                        height,
                        false,
                        rots_utxo::ShardId::new(target_shard_id),
                    )
                    .map_err(|e| format!("Transacción rechazada: {e}"))
                });

                let verified_fee = match verified_fee_res {
                    Ok(fee) => fee,
                    Err(msg) => {
                        return JsonRpcResponse::error(req.id, JsonRpcError::invalid_params(&msg));
                    }
                };

                // 2c. Re-adquirir en orden canónico `utxo_set -> mempool` para inserción atómica sin re-ejecutar PQC/STARK
                let insert_res = {
                    let utxo = Self::lock_unpoisoned(&target_utxo_arc);
                    let mut mempool = Self::lock_unpoisoned(&target_mempool_arc);
                    mempool.insert_for_shard_preverified(tx, &utxo, height, now, verified_fee)
                };

                match insert_res {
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

        let leaves = block.merkle_leaves();
        let tree = match MerkleTree512::from_leaves(&leaves) {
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
