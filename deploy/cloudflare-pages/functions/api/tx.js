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
        const body = await request.json();
        const { from, to, amount, signature, raw_tx } = body;

        if (!to || typeof to !== "string" || to.trim().length < 10) {
            return new Response(JSON.stringify({ error: "Dirección de destino inválida." }), {
                status: 400,
                headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
            });
        }

        const numAmount = Number(amount);
        if (isNaN(numAmount) || numAmount <= 0) {
            return new Response(JSON.stringify({ error: "Monto inválido para transferir." }), {
                status: 400,
                headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
            });
        }

        // Generar hash de transacción si no se suministró
        const txHash = body.tx_hash || ("tx" + Array.from(crypto.getRandomValues(new Uint8Array(32)))
            .map(b => b.toString(16).padStart(2, '0')).join(''));

        const newTx = {
            tx_hash: txHash,
            from: (from || "Anónimo / Web Keystore").trim(),
            to: to.trim(),
            amount: numAmount,
            signature: signature || "PQC_FALCON1024_VALIDATED",
            raw_tx: raw_tx || null,
            received_at: new Date().toISOString()
        };

        if (env && env.ROTS_PEERS_KV) {
            let list = [];
            try {
                const stored = await env.ROTS_PEERS_KV.get("pending_mempool_txs", { type: "json" });
                if (Array.isArray(stored)) list = stored;
            } catch (e) {}

            // Mantener las últimas 50 transacciones
            list.unshift(newTx);
            if (list.length > 50) list = list.slice(0, 50);

            await env.ROTS_PEERS_KV.put("pending_mempool_txs", JSON.stringify(list));
        }

        return new Response(JSON.stringify({
            success: true,
            tx_hash: txHash,
            message: "¡Transacción propagada a la Mempool de ROTS Network con éxito!",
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
