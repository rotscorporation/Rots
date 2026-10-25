//! Despachador y manejadores de métodos JSON-RPC para Rots.

use std::sync::{Arc, Mutex};

use rots_consensus_types::Block;
use rots_crypto_hash::Hash512;
use rots_mempool::Mempool;
use rots_staking::StakingPool;
use rots_storage::{Database, StorageCodec};
use rots_types::BlockHeight;
use rots_utxo::UtxoSet;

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
}

/// Ejecutor de métodos JSON-RPC.
pub struct RpcDispatcher;

impl RpcDispatcher {
    pub fn dispatch(req: JsonRpcRequest, ctx: &RpcContext) -> JsonRpcResponse {
        match req.method.as_str() {
            "rots_chainId" => {
                let res = format!("\"{}\"", ctx.chain_id);
                JsonRpcResponse::success(req.id, res)
            }
            "rots_blockNumber" => {
                let db = ctx.db.lock().unwrap();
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
                    let db = ctx.db.lock().unwrap();
                    db.load_metadata()
                        .ok()
                        .flatten()
                        .map(|m| m.highest_height.as_u64())
                        .unwrap_or(0)
                };
                let mempool_size = ctx.mempool.lock().unwrap().len();
                let (total_staked, candidates_count, committee_size, epoch) = {
                    let pool = ctx.staking_pool.lock().unwrap();
                    (
                        pool.total_bonded_stake().as_atomic(),
                        pool.all_candidates().len(),
                        pool.active_committee().validators().len(),
                        pool.current_epoch().as_u64(),
                    )
                };

                let res = format!(
                    "{{\"chain_id\":\"{}\",\"block_height\":{},\"mempool_size\":{},\"total_bonded_stake\":{},\"candidates_count\":{},\"committee_size\":{},\"epoch\":{},\"crypto_signature\":\"ML-DSA-87 + Falcon-1024\",\"hash_algo\":\"BLAKE3-512\",\"consensus\":\"2-Chain HotStuff BFT\"}}",
                    ctx.chain_id, height, mempool_size, total_staked, candidates_count, committee_size, epoch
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
                let db = ctx.db.lock().unwrap();
                match db.get_block_by_height(BlockHeight::from(height_u64)) {
                    Ok(block) => {
                        let json = Self::block_to_json(&block, include_txs);
                        JsonRpcResponse::success(req.id, json)
                    }
                    Err(_) => JsonRpcResponse::success(req.id, "null".into()),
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
                let db = ctx.db.lock().unwrap();
                match db.get_block_by_hash(&block_hash) {
                    Ok(block) => {
                        let json = Self::block_to_json(&block, include_txs);
                        JsonRpcResponse::success(req.id, json)
                    }
                    Err(_) => JsonRpcResponse::success(req.id, "null".into()),
                }
            }
            "rots_getLatestBlocks" => {
                let limit = req.params.first().and_then(|p| p.parse::<u64>().ok()).unwrap_or(10).min(50);
                let db = ctx.db.lock().unwrap();
                let highest = db
                    .load_metadata()
                    .ok()
                    .flatten()
                    .map(|m| m.highest_height.as_u64())
                    .unwrap_or(0);

                let start = if highest >= limit { highest + 1 - limit } else { 0 };
                let mut blocks_json = Vec::new();
                for h in (start..=highest).rev() {
                    if let Ok(block) = db.get_block_by_height(BlockHeight::from(h)) {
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

                let utxo = ctx.utxo_set.lock().unwrap();
                let balance = utxo.get_balance(&addr);
                let res = format!(
                    "{{\"atomic\":{},\"formatted\":\"{}\"}}",
                    balance.as_atomic(),
                    balance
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

                let utxo = ctx.utxo_set.lock().unwrap();
                let list = utxo.get_utxos_for_address(&addr);
                let mut json_items = Vec::new();
                for (outpoint, amount) in list {
                    let tx_id_hex = Self::hex_encode(outpoint.tx_id.as_bytes());
                    json_items.push(format!(
                        "{{\"tx_id\":\"{}\",\"index\":{},\"amount\":{}}}",
                        tx_id_hex, outpoint.index, amount.as_atomic()
                    ));
                }
                let res = format!("[{}]", json_items.join(","));
                JsonRpcResponse::success(req.id, res)
            }
            "rots_getStakeInfo" => {
                let pool = ctx.staking_pool.lock().unwrap();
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
                let pool = ctx.staking_pool.lock().unwrap();
                let epoch = pool.current_epoch().as_u64();
                let res = format!("{{\"current_epoch\":{},\"status\":\"Active\"}}", epoch);
                JsonRpcResponse::success(req.id, res)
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
                    Ok((t, _)) => t,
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
                    let db = ctx.db.lock().unwrap();
                    db.load_metadata()
                        .ok()
                        .flatten()
                        .map(|m| m.highest_height)
                        .unwrap_or(BlockHeight::GENESIS)
                };

                // 2. Adquirir cerrojos siguiendo el orden canónico estricto: utxo_set -> mempool
                let utxo = ctx.utxo_set.lock().unwrap();
                let mut mempool = ctx.mempool.lock().unwrap();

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
            other => JsonRpcResponse::error(req.id, JsonRpcError::method_not_found(other)),
        }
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

    fn parse_height(s: &str) -> Result<u64, String> {
        let clean = s.trim();
        if clean.starts_with("0x") || clean.starts_with("0X") {
            u64::from_str_radix(&clean[2..], 16)
                .map_err(|e| format!("Altura hex inválida: {}", e))
        } else {
            clean
                .parse::<u64>()
                .map_err(|e| format!("Altura decimal inválida: {}", e))
        }
    }

    fn parse_hash512(s: &str) -> Option<Hash512> {
        let bytes = Self::hex_decode(s).ok()?;
        if bytes.len() != 64 {
            return None;
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Some(Hash512::from_bytes(arr))
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
        let clean = s.trim().trim_start_matches("0x");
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
