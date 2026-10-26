// ==============================================================================
// CLOUDFLARE PAGES FUNCTION: ESTADO DE RED GLOBAL Y ALTURA DE BLOQUES
// Endpoint: /api/network
// ==============================================================================

export async function onRequestGet(context) {
    const { env } = context;

    let height = 1;
    let blockHash = "b23299a8d5c00b47af7b694278f5d9f1f80718928dd2d16b66b07a6a2998deaeb3e7ff92c6bc87faca602cb87e7d975a4767ee212adcc3a0aa78112cb9e8c042";
    let peersCount = 1;
    let mempoolCount = 0;

    if (env && env.ROTS_PEERS_KV) {
        try {
            const status = await env.ROTS_PEERS_KV.get("latest_network_status", { type: "json" });
            if (status && status.height) {
                height = status.height;
                if (status.block_hash) blockHash = status.block_hash;
            }

            const peers = await env.ROTS_PEERS_KV.get("registered_validators", { type: "json" });
            if (Array.isArray(peers)) peersCount = peers.length;

            const mempool = await env.ROTS_PEERS_KV.get("pending_mempool_txs", { type: "json" });
            if (Array.isArray(mempool)) mempoolCount = mempool.length;
        } catch (e) {
            console.error("Error leyendo network status:", e);
        }
    }

    return new Response(JSON.stringify({
        chain_id: "rots-mainnet-1",
        block_height: height,
        latest_block_hash: blockHash,
        active_validators: peersCount,
        mempool_size: mempoolCount,
        total_bonded_stake: "10000000000000000000000",
        pqc_schemes: ["ML-DSA-87", "Falcon-1024", "Bulletproofs-128"],
        timestamp: Date.now()
    }, null, 2), {
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Cache-Control": "public, max-age=5"
        }
    });
}

export async function onRequestOptions() {
    return new Response(null, {
        headers: {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
            "Access-Control-Max-Age": "86400"
        }
    });
}
