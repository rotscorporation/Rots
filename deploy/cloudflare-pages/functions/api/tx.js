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

    // AUD7-M11: Fail-closed 503 cuando ROTS_PEERS_KV no está vinculado o falla su lectura.
    if (!env || !env.ROTS_PEERS_KV) {
        return new Response(JSON.stringify({
            error: "Almacenamiento de mempool (ROTS_PEERS_KV) no disponible."
        }), {
            status: 503,
            headers: BASE_HEADERS
        });
    }

    let recentTxs = [];
    try {
        const list = await env.ROTS_PEERS_KV.get("pending_mempool_txs", { type: "json" });
        if (Array.isArray(list)) recentTxs = list;
    } catch (e) {
        console.error("Error leyendo pending_mempool_txs:", e);
        return new Response(JSON.stringify({
            error: "Error temporal leyendo estado de mempool."
        }), {
            status: 503,
            headers: BASE_HEADERS
        });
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

function expandIpv6ToHextets(ip) {
    const clean = ip.split("%")[0].toLowerCase();
    const sides = clean.split("::");
    if (sides.length > 2) return null;
    const parsePart = (part) => {
        if (!part) return [];
        const tokens = part.split(":");
        const out = [];
        for (const t of tokens) {
            if (t.includes(".")) {
                const octs = t.split(".").map(Number);
                if (octs.length !== 4 || octs.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
                out.push(((octs[0] << 8) | octs[1]).toString(16).padStart(4, "0"));
                out.push(((octs[2] << 8) | octs[3]).toString(16).padStart(4, "0"));
            } else {
                if (!/^[0-9a-f]{1,4}$/.test(t)) return null;
                out.push(t.padStart(4, "0"));
            }
        }
        return out;
    };
    const left = parsePart(sides[0]);
    if (left === null) return null;
    if (sides.length === 1) return left.length === 8 ? left : null;
    const right = parsePart(sides[1]);
    if (right === null) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    return [...left, ...Array(missing).fill("0000"), ...right];
}

function normalizeClientIpBucket(rawIp) {
    const ip = (rawIp || "").trim().toLowerCase();
    if (!ip) return "unknown";
    if (ip.includes(":")) {
        const hextets = expandIpv6ToHextets(ip);
        if (hextets) {
            return `v6:${hextets.slice(0, 4).join(":")}`;
        }
        return `v6-invalid:${ip.slice(0, 32)}`;
    }
    return `v4:${ip}`;
}

async function readBoundedText(request, maxBytes) {
    if (!request.body) return "";
    const reader = request.body.getReader();
    const decoder = new TextDecoder();
    let total = 0;
    let out = "";
    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            total += value.byteLength;
            if (total > maxBytes) {
                try { await reader.cancel(); } catch (_) {}
                return null;
            }
            out += decoder.decode(value, { stream: true });
        }
        out += decoder.decode();
        return out;
    } finally {
        reader.releaseLock();
    }
}

export async function onRequestPost(context) {
    const { request, env } = context;

    try {
        // M-06: Exigir Content-Type: application/json ANTES de consultar/escribir KV (cierra DoS CORS simple text/plain)
        const contentType = (request.headers.get("Content-Type") || "").toLowerCase();
        if (!contentType.startsWith("application/json")) {
            return new Response(JSON.stringify({
                error: "Content-Type debe ser application/json."
            }), {
                status: 415,
                headers: BASE_HEADERS
            });
        }

        const clientBucket = normalizeClientIpBucket(request.headers.get("CF-Connecting-IP"));

        // MED-09: Límite estricto de body (4.5 MiB) ANTES de leer/parsear JSON
        const contentLen = Number(request.headers.get("Content-Length") || 0);
        if (contentLen > 4718592) {
            return new Response(JSON.stringify({
                error: "Cuerpo de transacción demasiado grande (máx 4.5 MiB)."
            }), {
                status: 413,
                headers: BASE_HEADERS
            });
        }

        // AUD10-M03: Rate-limiting atómico nativo (ROTS_RL_TX) con defensa secundaria / fallback KV por hora.
        // Fail-closed (503) ante fallo de ambos mecanismos.
        let nativeRlOk = false;
        const limiter = env && env.ROTS_RL_TX;
        if (limiter && typeof limiter.limit === "function") {
            try {
                const { success } = await limiter.limit({ key: clientBucket });
                if (!success) {
                    return new Response(JSON.stringify({
                        error: "Límite de propagación excedido para esta IP/subred. Intente más tarde."
                    }), {
                        status: 429,
                        headers: BASE_HEADERS
                    });
                }
                nativeRlOk = true;
            } catch (_rlErr) {
                // Continúa al contador KV como defensa secundaria / fallback
            }
        }

        // AUD12-M07: Usar contador KV únicamente como fallback cuando el rate-limiter nativo (ROTS_RL_TX) no esté disponible o falle.
        let kvRlOk = false;
        if (!nativeRlOk && env && env.ROTS_PEERS_KV) {
            try {
                const ipKey = `rate_limit_tx_${clientBucket}`;
                const ipCount = Number(await env.ROTS_PEERS_KV.get(ipKey)) || 0;
                if (ipCount >= 30) {
                    return new Response(JSON.stringify({
                        error: "Límite de propagación excedido para esta IP/subred (máx 30 tx/hora). Intente más tarde."
                    }), {
                        status: 429,
                        headers: BASE_HEADERS
                    });
                }
                await env.ROTS_PEERS_KV.put(ipKey, String(ipCount + 1), { expirationTtl: 3600 });
                kvRlOk = true;
            } catch (_kvErr) {
                return new Response(JSON.stringify({
                    error: "Servicio de rate limiting temporalmente no disponible."
                }), {
                    status: 503,
                    headers: BASE_HEADERS
                });
            }
        }

        if (!nativeRlOk && !kvRlOk) {
            return new Response(JSON.stringify({
                error: "Servicio de rate limiting (ROTS_RL_TX / ROTS_PEERS_KV) no disponible."
            }), {
                status: 503,
                headers: BASE_HEADERS
            });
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
        // MED-09 / AUD5-B08: Exigir HTTPS válido sin credenciales embebidas ni destinos privados/loopback (anti-SSRF)
        let parsedRpcUrl;
        try {
            parsedRpcUrl = new URL(rpcUrl);
        } catch (_uErr) {
            return new Response(JSON.stringify({
                error: "Configuración insegura: ROTS_RPC_URL no es una URL válida."
            }), {
                status: 500,
                headers: BASE_HEADERS
            });
        }
        // AUD7-M05: Normalizar FQDN con punto final (ej. "localhost.") y bloquear .internal y prefijos IPv6 especiales
        const hostLower = parsedRpcUrl.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
        const isPrivateOrReservedIpv4 = (octets) => {
            const [a, b, c] = octets;
            return (
                a === 0 || a === 10 || a === 127 ||
                (a === 100 && b >= 64 && b <= 127) ||
                (a === 169 && b === 254) ||
                (a === 172 && b >= 16 && b <= 31) ||
                (a === 192 && b === 0 && (c === 0 || c === 2)) ||
                (a === 192 && b === 168) ||
                (a === 198 && (b === 18 || b === 19)) ||
                (a === 198 && b === 51 && c === 100) ||
                (a === 203 && b === 0 && c === 113) ||
                a >= 224
            );
        };
        const isPrivateOrLocalHost = (host) => {
            if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
                return true;
            }
            if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
                const octs = host.split(".").map(Number);
                return octs.some((n) => !Number.isInteger(n) || n < 0 || n > 255) || isPrivateOrReservedIpv4(octs);
            }
            if (host.includes(":")) {
                const h = expandIpv6ToHextets(host);
                if (!h) return true; // Fail-closed ante IPv6 malformada
                const first = parseInt(h[0], 16);
                const allZero = h.every((x) => x === "0000");
                const isLoopback = h.slice(0, 7).every((x) => x === "0000") && h[7] === "0001";
                const isUla = (first & 0xfe00) === 0xfc00;        // fc00::/7
                const isLinkLocal = (first & 0xffc0) === 0xfe80;  // fe80::/10
                const isSiteLocal = (first & 0xffc0) === 0xfec0;  // fec0::/10 (obsoleto)
                const isMulticast = (first & 0xff00) === 0xff00;  // ff00::/8
                const isDiscard = h[0] === "0100" && h.slice(1, 4).every((x) => x === "0000"); // 100::/64
                const isNat64 = h[0] === "0064" && h[1] === "ff9b" && (h[2] === "0001" || h.slice(2, 6).every((x) => x === "0000")); // 64:ff9b::/96 y 64:ff9b:1::/48
                const isIpv4Translated = h.slice(0, 4).every((x) => x === "0000") && h[4] === "ffff" && h[5] === "0000"; // ::ffff:0:0:0/96
                // AUD7-B11: Bloquear prefijos de transición/especiales adicionales (6to4, Teredo, documentación, ::/96)
                const is6to4 = h[0] === "2002"; // 2002::/16
                const isTeredoOrDoc = h[0] === "2001" && (h[1] === "0000" || h[1] === "0db8"); // 2001::/32 y 2001:db8::/32
                const isIpv4Compat = h.slice(0, 6).every((x) => x === "0000"); // ::/96
                if (allZero || isLoopback || isUla || isLinkLocal || isSiteLocal || isMulticast || isDiscard || isNat64 || isIpv4Translated || is6to4 || isTeredoOrDoc || isIpv4Compat) return true;
                // ::ffff:0:0/96 (IPv4-mapped IPv6)
                if (h.slice(0, 5).every((x) => x === "0000") && h[5] === "ffff") {
                    const hi = parseInt(h[6], 16);
                    const lo = parseInt(h[7], 16);
                    return isPrivateOrReservedIpv4([(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
                }
                return false;
            }
            return false;
        };
        const isPrivateOrLocal = isPrivateOrLocalHost(hostLower);
        const isAllowedPort = parsedRpcUrl.port === "" || parsedRpcUrl.port === "443";
        if (parsedRpcUrl.protocol !== "https:" || !isAllowedPort || parsedRpcUrl.username || parsedRpcUrl.password || isPrivateOrLocal) {
            return new Response(JSON.stringify({
                error: "Configuración insegura: ROTS_RPC_URL debe ser HTTPS público sin credenciales ni hosts privados."
            }), {
                status: 500,
                headers: BASE_HEADERS
            });
        }

        const rawBody = await readBoundedText(request, 4718592);
        if (rawBody === null) {
            return new Response(JSON.stringify({
                error: "Cuerpo de transacción demasiado grande (máx 4.5 MiB)."
            }), {
                status: 413,
                headers: BASE_HEADERS
            });
        }
        let body;
        try {
            body = JSON.parse(rawBody);
        } catch (_parseErr) {
            return new Response(JSON.stringify({
                error: "JSON malformado en el cuerpo de la solicitud."
            }), {
                status: 400,
                headers: BASE_HEADERS
            });
        }
        if (!body || typeof body !== "object" || Array.isArray(body)) {
            return new Response(JSON.stringify({
                error: "El cuerpo JSON debe ser un objeto con el campo `raw_tx`."
            }), {
                status: 400,
                headers: BASE_HEADERS
            });
        }
        const rawTxInput = typeof body.raw_tx === "string" ? body.raw_tx.trim() : "";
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
        const rpcToken = ((env && (env.ROTS_RPC_AUTH_TOKEN || env.ROTS_RPC_TOKEN)) || "").trim();
        if (rpcToken.length > 0) {
            rpcHeaders["Authorization"] = `Bearer ${rpcToken}`;
        }

        const rpcResp = await fetch(rpcUrl, {
            method: "POST",
            headers: rpcHeaders,
            redirect: "error",
            signal: AbortSignal.timeout(8000),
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

        // AUD5-B08: Lectura estrictamente acotada de respuesta upstream (máx 64 KiB)
        const rpcRespText = await readBoundedText(rpcResp, 65536);
        if (rpcRespText === null) {
            return new Response(JSON.stringify({
                error: "Respuesta upstream del nodo RPC excede el tamaño máximo permitido."
            }), {
                status: 502,
                headers: BASE_HEADERS
            });
        }
        let rpcJson;
        try {
            rpcJson = JSON.parse(rpcRespText);
        } catch (_rpcParseErr) {
            return new Response(JSON.stringify({
                error: "Respuesta JSON inválida del nodo RPC upstream."
            }), {
                status: 502,
                headers: BASE_HEADERS
            });
        }
        if (rpcJson.error) {
            return new Response(JSON.stringify({
                error: "Transacción rechazada por el nodo validador L1."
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
