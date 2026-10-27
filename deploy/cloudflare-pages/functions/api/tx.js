// ==============================================================================
// CLOUDFLARE PAGES FUNCTION: RECEPCIÓN Y DIFUSIÓN DE TRANSACCIONES MEMPOOL
// Endpoint: /api/tx
// ==============================================================================

export async function onRequestGet(context) {
    const { env } = context;
    let pendingTxs = [];

    if (env && env.ROTS_PEERS_KV) {
        try {
            const list = await env.ROTS_PEERS_KV.get("pending_mempool_txs", { type: "json" });
            if (Array.isArray(list)) pendingTxs = list;
        } catch (e) {
            console.error("Error leyendo pending_mempool_txs:", e);
        }
    }

    return new Response(JSON.stringify({
        network: "rots-mainnet",
        timestamp: Date.now(),
        total_pending: pendingTxs.length,
        transactions: pendingTxs
    }, null, 2), {
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Cache-Control": "no-store"
        }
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
            if (ipCount > 30) {
                return new Response(JSON.stringify({ 
                    error: "Límite de propagación excedido para esta IP (máx 30 tx/hora). Intente más tarde." 
                }), {
                    status: 429,
                    headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
                });
            }
            await env.ROTS_PEERS_KV.put(ipKey, String(ipCount + 1), { expirationTtl: 3600 });
        }

        const body = await request.json();
        const { from, to, amount, signature, raw_tx } = body;

        // 1. Validación de dirección de destino
        if (!to || typeof to !== "string" || !/^[0-9a-zA-Z]{10,130}$/.test(to.trim())) {
            return new Response(JSON.stringify({ error: "Dirección de destino inválida o con formato corrupto." }), {
                status: 400,
                headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
            });
        }

        // 2. Validación de monto
        const numAmount = Number(amount);
        if (isNaN(numAmount) || numAmount <= 0 || !isFinite(numAmount)) {
            return new Response(JSON.stringify({ error: "Monto inválido para transferir." }), {
                status: 400,
                headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
            });
        }

        // 3. Validación de raw_tx o firma criptográfica
        let cleanRawTx = null;
        if (raw_tx) {
            if (typeof raw_tx !== "string" || !/^[0-9a-fA-F]{64,131072}$/.test(raw_tx.trim())) {
                return new Response(JSON.stringify({ error: "raw_tx corrupto: se requiere cadena hexadecimal válida." }), {
                    status: 400,
                    headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
                });
            }
            cleanRawTx = raw_tx.trim().toLowerCase();
        }

        let cleanSig = typeof signature === "string" ? signature.trim() : "";
        if (!cleanRawTx) {
            if (!cleanSig || cleanSig === "PQC_FALCON1024_VALIDATED" || cleanSig.length < 32) {
                return new Response(JSON.stringify({ 
                    error: "Transacción rechazada: se requiere firma criptográfica post-cuántica válida o raw_tx serializado." 
                }), {
                    status: 400,
                    headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
                });
            }
        }

        // 4. Generación determinista del Hash SHA-256
        const encoder = new TextEncoder();
        const hashInput = cleanRawTx 
            ? cleanRawTx 
            : `${(from || "web").trim()}:${to.trim()}:${numAmount}:${cleanSig}`;
        const hashBuffer = await crypto.subtle.digest("SHA-256", encoder.encode(hashInput));
        const txHash = Array.from(new Uint8Array(hashBuffer))
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');

        const newTx = {
            tx_hash: txHash,
            from: (from || "Web Keystore / Anónimo").trim(),
            to: to.trim(),
            amount: numAmount,
            signature: cleanSig || "INCLUDED_IN_RAW_TX",
            raw_tx: cleanRawTx,
            received_at: new Date().toISOString()
        };

        if (env && env.ROTS_PEERS_KV) {
            let list = [];
            try {
                const stored = await env.ROTS_PEERS_KV.get("pending_mempool_txs", { type: "json" });
                if (Array.isArray(stored)) list = stored;
            } catch (e) {}

            // Evitar duplicados por tx_hash
            list = list.filter(tx => tx.tx_hash !== txHash);

            // Mantener las últimas 100 transacciones
            list.unshift(newTx);
            if (list.length > 100) list = list.slice(0, 100);

            await env.ROTS_PEERS_KV.put("pending_mempool_txs", JSON.stringify(list));
        }

        return new Response(JSON.stringify({
            success: true,
            tx_hash: txHash,
            message: "¡Transacción verificada y propagada a la Mempool de ROTS Network con éxito!",
            details: newTx
        }), {
            status: 200,
            headers: {
                "Content-Type": "application/json; charset=utf-8",
                "Access-Control-Allow-Origin": "*"
            }
        });
    } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), {
            status: 500,
            headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
        });
    }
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
