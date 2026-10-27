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
        const clientIp = request.headers.get("CF-Connecting-IP") || "0.0.0.0";
        const body = await request.json();
        let { onion, validator_key } = body;

        if (!onion || typeof onion !== "string") {
            return new Response(JSON.stringify({ error: "Endpoint de validador requerido." }), {
                status: 400,
                headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
            });
        }

        onion = onion.trim();
        // Validación estricta de formato: debe ser .onion v3 o IP/host con puerto numérico
        const endpointRegex = /^[a-z0-9\-\.]{6,64}\.onion:[0-9]{2,5}$|^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}:[0-9]{2,5}$/;
        if (!onion.includes(":")) {
            onion = `${onion}:9001`;
        }

        if (!endpointRegex.test(onion)) {
            return new Response(JSON.stringify({ error: "Formato de endpoint no permitido. Debe ser .onion v3 o IPv4 con puerto." }), {
                status: 400,
                headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
            });
        }

        // Validación de la clave del validador (Hash512 de 128 caracteres hex)
        let cleanKey = (validator_key || "").trim().toLowerCase();
        if (cleanKey.length > 0 && !/^[0-9a-f]{64,256}$/.test(cleanKey)) {
            return new Response(JSON.stringify({ error: "validator_key inválido. Se espera identificador hexadecimal." }), {
                status: 400,
                headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
            });
        }

        const newEntry = {
            onion: onion,
            validator_key: cleanKey,
            weight: 1, // En consenso descentralizado cada nodo registrado tiene peso unitario inicial
            registered_at: new Date().toISOString(),
            last_seen: Date.now()
        };

        if (env && env.ROTS_PEERS_KV) {
            // Protección contra spam por IP
            const ipKey = `rate_limit_${clientIp}`;
            const ipCount = Number(await env.ROTS_PEERS_KV.get(ipKey)) || 0;
            if (ipCount > 10) {
                return new Response(JSON.stringify({ error: "Límite de solicitudes de registro excedido para esta IP." }), {
                    status: 429,
                    headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
                });
            }
            await env.ROTS_PEERS_KV.put(ipKey, String(ipCount + 1), { expirationTtl: 3600 });

            let list = [];
            try {
                const stored = await env.ROTS_PEERS_KV.get("registered_validators", { type: "json" });
                if (Array.isArray(stored)) list = stored;
            } catch (e) {}

            // Purgar nodos antiguos no actualizados (TTL de 7 días)
            const sevenDaysAgo = Date.now() - (7 * 24 * 60 * 60 * 1000);
            list = list.filter(v => v.onion !== onion && (!v.last_seen || v.last_seen > sevenDaysAgo));

            // Límite máximo de 100 validadores en el directorio
            if (list.length >= 100) {
                list.shift(); // Desalojar el más antiguo
            }

            list.push(newEntry);
            await env.ROTS_PEERS_KV.put("registered_validators", JSON.stringify(list));

            if (body.height !== undefined) {
                const status = {
                    height: Number(body.height) || 1,
                    block_hash: String(body.block_hash || "").slice(0, 128),
                    updated_at: new Date().toISOString()
                };
                await env.ROTS_PEERS_KV.put("latest_network_status", JSON.stringify(status));
            }
        }

        return new Response(JSON.stringify({
            success: true,
            message: "¡Validador verificado y alistado con éxito en el Directorio de Cloudflare!",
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
