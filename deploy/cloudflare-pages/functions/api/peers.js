// ==============================================================================
// CLOUDFLARE PAGES FUNCTION: REGISTRO Y AUTO-DESCUBRIMIENTO DE NODOS ROTS
// Endpoint: /api/peers
// ==============================================================================

export async function onRequestGet(context) {
    const { env } = context;
    
    // Lista de nodos génesis fundadores por defecto
    let defaultValidators = [
        {
            onion: "rotsval177523c8170eae865858f8698c06eca09464c0d052f202c1cc3096e3.onion:9001",
            validator_key: "77523c8170eae865858f8698c06eca09464c0d052f202c1cc3096e36f0fe8be4d2c058d1ccdb662c86694d9d18c45983b6b0484571e7730f4bd0a70b101ead1d",
            weight: 1,
            added_at: "Génesis"
        }
    ];

    let validators = defaultValidators;

    // Si Cloudflare KV (ROTS_PEERS_KV) está configurado en el panel, leemos de allí
    if (env && env.ROTS_PEERS_KV) {
        try {
            const stored = await env.ROTS_PEERS_KV.get("registered_validators", { type: "json" });
            if (stored && Array.isArray(stored) && stored.length > 0) {
                // Filtrar nodos de ejemplo si hay validadores reales
                const realValidators = stored.filter(v => !v.onion.startsWith("rotsval1775"));
                validators = realValidators.length > 0 ? realValidators : stored;
            }
        } catch (e) {
            console.error("Error leyendo ROTS_PEERS_KV:", e);
        }
    }

    const peers = validators.map(v => v.onion).filter(Boolean);

    const responsePayload = {
        network: "rots-mainnet",
        timestamp: Date.now(),
        total_peers: peers.length,
        peers: peers,
        validators: validators
    };

    return new Response(JSON.stringify(responsePayload, null, 2), {
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Cache-Control": "public, max-age=10"
        }
    });
}

export async function onRequestPost(context) {
    const { request, env } = context;

    try {
        const body = await request.json();
        let { onion, validator_key, weight } = body;

        if (!onion || typeof onion !== "string" || onion.trim().length < 6) {
            return new Response(JSON.stringify({ error: "Dirección .onion o endpoint inválido." }), {
                status: 400,
                headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
            });
        }

        onion = onion.trim();
        if (!onion.includes(":")) {
            onion = `${onion}:9001`;
        }

        const newEntry = {
            onion: onion,
            validator_key: (validator_key || "").trim(),
            weight: Number(weight) || 1,
            registered_at: new Date().toISOString()
        };

        if (env && env.ROTS_PEERS_KV) {
            let list = [];
            try {
                const stored = await env.ROTS_PEERS_KV.get("registered_validators", { type: "json" });
                if (Array.isArray(stored)) list = stored;
            } catch (e) {}

            // Reemplazar si ya existe la misma dirección onion
            list = list.filter(v => v.onion !== onion);
            list.push(newEntry);

            await env.ROTS_PEERS_KV.put("registered_validators", JSON.stringify(list));

            if (body.height !== undefined) {
                const status = {
                    height: Number(body.height) || 1,
                    block_hash: body.block_hash || "",
                    updated_at: new Date().toISOString()
                };
                await env.ROTS_PEERS_KV.put("latest_network_status", JSON.stringify(status));
            }
        }

        return new Response(JSON.stringify({
            success: true,
            message: "¡Validador alistado con éxito en el Directorio de Cloudflare!",
            entry: newEntry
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
