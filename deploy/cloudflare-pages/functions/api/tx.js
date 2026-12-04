// ==============================================================================
// CLOUDFLARE PAGES FUNCTION: PROXY VERIFICADO DE TRANSACCIONES HACIA NODO RPC L1
// Endpoint: /api/tx
// ==============================================================================
// Política de seguridad de producción:
// - PROHIBIDO aceptar marcadores simbólicos ("PQC_MLDSA87_VALIDATED") ni firmas
//   sin verificar criptográficamente en un nodo validador real.
// - Exige exclusivamente `raw_tx` hexadecimal canónico y lo reenvía mediante
//   JSON-RPC `rots_sendRawTransaction` al nodo configurado en `env.ROTS_RPC_URL`.
// - Si no hay nodo RPC configurado, retorna HTTP 503 (nunca finge éxito en KV).

const BASE_HEADERS = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
};

export async function onRequestGet(context) {
    const { env } = context;
    let recentTxs = [];

    if (env && env.ROTS_PEERS_KV) {
        try {
            const list = await env.ROTS_PEERS_KV.get("pending_mempool_txs", { type: "json" });
            if (Array.isArray(list)) recentTxs = list;
        } catch (e) {
            console.error("Error leyendo pending_mempool_txs:", e);
        }
    }

    return new Response(JSON.stringify({
        network: "rots-mainnet",
        rpc_configured: Boolean(env && env.ROTS_RPC_URL),
        timestamp: Date.now(),
        total_pending: recentTxs.length,
        transactions: recentTxs
    }, null, 2), {
        status: 200,
        headers: BASE_HEADERS
    });
}

export async function onRequestPost(context) {
    const { request, env } = context;

    try {
        const clientIp = request.headers.get("CF-Connecting-IP") || "0.0.0.0";

        // Protección contra saturación por IP si KV está disponible
        if (env && env.ROTS_PEERS_KV) {
            const ipKey = `rate_limit_tx_${clientIp}`;
            const ipCount = Number(await env.ROTS_PEERS_KV.get(ipKey)) || 0;
            if (ipCount >= 30) {
                return new Response(JSON.stringify({
                    error: "Límite de propagación excedido para esta IP (máx 30 tx/hora). Intente más tarde."
                }), {
                    status: 429,
                    headers: BASE_HEADERS
                });
            }
            await env.ROTS_PEERS_KV.put(ipKey, String(ipCount + 1), { expirationTtl: 3600 });
        }

        const rpcUrl = env && typeof env.ROTS_RPC_URL === "string" ? env.ROTS_RPC_URL.trim() : "";
        if (!rpcUrl) {
            return new Response(JSON.stringify({
                error: "Gateway RPC no configurado (falta ROTS_RPC_URL). Envíe la transacción directamente a su nodo local 127.0.0.1:8545."
            }), {
                status: 503,
                headers: BASE_HEADERS
            });
        }

        const body = await request.json();
        const rawTxInput = body && typeof body.raw_tx === "string" ? body.raw_tx.trim() : "";
        const cleanHex = rawTxInput.replace(/^0x/i, "");

        // Exigir obligatoriamente `raw_tx` binario serializado en hex (mínimo 64 hex chars, máx 2 MiB = 4,194,304 hex chars)
        if (!cleanHex || cleanHex.length < 64 || cleanHex.length > 4194304 || cleanHex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleanHex)) {
            return new Response(JSON.stringify({
                error: "Transacción rechazada: se requiere `raw_tx` hexadecimal canónico firmado con PQC (ML-DSA-87 / Falcon-1024)."
            }), {
                status: 400,
                headers: BASE_HEADERS
            });
        }

        const rpcHeaders = { "Content-Type": "application/json" };
        if (env && typeof env.ROTS_RPC_AUTH_TOKEN === "string" && env.ROTS_RPC_AUTH_TOKEN.trim().length > 0) {
            rpcHeaders["Authorization"] = `Bearer ${env.ROTS_RPC_AUTH_TOKEN.trim()}`;
        }

        const rpcResp = await fetch(rpcUrl, {
            method: "POST",
            headers: rpcHeaders,
            body: JSON.stringify({
                jsonrpc: "2.0",
                method: "rots_sendRawTransaction",
                params: [cleanHex.toLowerCase()],
                id: 1
            })
        });

        if (!rpcResp.ok) {
            return new Response(JSON.stringify({
                error: `El nodo RPC devolvió HTTP ${rpcResp.status} al validar la transacción.`
            }), {
                status: 502,
                headers: BASE_HEADERS
            });
        }

        const rpcJson = await rpcResp.json();
        if (rpcJson.error) {
            return new Response(JSON.stringify({
                error: rpcJson.error.message || "Transacción rechazada por el nodo validador L1."
            }), {
                status: 400,
                headers: BASE_HEADERS
            });
        }

        const validatedTxId = String(rpcJson.result || "");
        if (!validatedTxId) {
            return new Response(JSON.stringify({
                error: "Respuesta vacía del nodo RPC L1."
            }), {
                status: 502,
                headers: BASE_HEADERS
            });
        }

        const record = {
            tx_hash: validatedTxId,
            received_at: new Date().toISOString(),
            verified_by_l1_rpc: true
        };

        if (env && env.ROTS_PEERS_KV) {
            try {
                let list = [];
                const stored = await env.ROTS_PEERS_KV.get("pending_mempool_txs", { type: "json" });
                if (Array.isArray(stored)) list = stored;
                list = list.filter(tx => tx.tx_hash !== validatedTxId);
                list.unshift(record);
                if (list.length > 100) list = list.slice(0, 100);
                await env.ROTS_PEERS_KV.put("pending_mempool_txs", JSON.stringify(list));
            } catch (e) {
                console.error("Error actualizando caché KV tras validación RPC:", e);
            }
        }

        return new Response(JSON.stringify({
            success: true,
            tx_hash: validatedTxId,
            message: "Transacción verificada por el nodo validador L1 y aceptada en la mempool.",
            details: record
        }), {
            status: 200,
            headers: BASE_HEADERS
        });
    } catch (err) {
        return new Response(JSON.stringify({ error: "Error procesando solicitud de transacción." }), {
            status: 500,
            headers: BASE_HEADERS
        });
    }
}

export async function onRequestOptions() {
    return new Response(null, {
        status: 204,
        headers: {
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
            "Access-Control-Max-Age": "86400"
        }
    });
}
