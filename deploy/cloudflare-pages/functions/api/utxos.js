// =========================================================================
// ROTS GATEWAY DE LECTURA UTXO (CLOUDFLARE PAGES FUNCTION — AUD9-M16 / AUD10)
// Proxy de solo lectura `GET /api/utxos?address=<hex128>` hacia `env.ROTS_RPC_URL`
// con validación estricta anti-SSRF, validación Hash512 y rate-limit fail-closed por IP/subred.
// NOTA AUD9-M07 / AUD10-M02: Complementar en producción con regla Cloudflare WAF Rate Limiting
// en el edge o migrar a Durable Objects / Rate Limiting binding para serialización fuerte.
// =========================================================================

const RESPONSE_HEADERS = {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
};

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

function isPrivateOrReservedIpv4(octets) {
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
}

function isPrivateOrLocalHost(host) {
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
}

function isAllowedRpcUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return false;
    try {
        const parsedRpcUrl = new URL(rawUrl.trim());
        const hostLower = parsedRpcUrl.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
        const isPrivateOrLocal = isPrivateOrLocalHost(hostLower);
        const isAllowedPort = parsedRpcUrl.port === "" || parsedRpcUrl.port === "443";
        return (
            parsedRpcUrl.protocol === "https:" &&
            isAllowedPort &&
            !parsedRpcUrl.username &&
            !parsedRpcUrl.password &&
            !isPrivateOrLocal
        );
    } catch (_) {
        return false;
    }
}

async function readBoundedText(response, maxBytes) {
    if (!response.body) return "";
    const reader = response.body.getReader();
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

export async function onRequestGet(context) {
    const { request, env } = context;
    try {
        const url = new URL(request.url);
        const address = (url.searchParams.get("address") || "").trim();
        if (!/^[0-9a-fA-F]{128}$/.test(address) || /^0{128}$/.test(address)) {
            return new Response(
                JSON.stringify({ error: "Dirección ROTS inválida (se requieren 128 caracteres hex no nulos)." }),
                { status: 400, headers: RESPONSE_HEADERS }
            );
        }

        // AUD10-M03: Rate-limiting atómico nativo (ROTS_RL_UTXOS) con defensa secundaria / fallback KV por hora.
        // Comportamiento fail-closed (503) si ambos mecanismos no están disponibles o fallan.
        const clientBucket = normalizeClientIpBucket(request.headers.get("CF-Connecting-IP"));
        let nativeRlOk = false;
        const limiter = env && env.ROTS_RL_UTXOS;
        if (limiter && typeof limiter.limit === "function") {
            try {
                const { success } = await limiter.limit({ key: clientBucket });
                if (!success) {
                    return new Response(
                        JSON.stringify({ error: "Límite de consultas UTXO excedido para esta IP/subred. Intente más tarde." }),
                        { status: 429, headers: RESPONSE_HEADERS }
                    );
                }
                nativeRlOk = true;
            } catch (_rlErr) {
                // Continúa al contador KV como defensa secundaria / fallback
            }
        }

        // AUD12-M07: Usar contador KV únicamente como fallback cuando el rate-limiter nativo (ROTS_RL_UTXOS) no esté disponible o falle.
        let kvRlOk = false;
        if (!nativeRlOk && env && env.ROTS_PEERS_KV) {
            try {
                const bucketKey = `utxo_rl_${clientBucket}`;
                const count = Number(await env.ROTS_PEERS_KV.get(bucketKey)) || 0;
                if (count >= 60) {
                    return new Response(
                        JSON.stringify({ error: "Límite de consultas UTXO excedido para esta IP/subred. Intente más tarde." }),
                        { status: 429, headers: RESPONSE_HEADERS }
                    );
                }
                await env.ROTS_PEERS_KV.put(bucketKey, String(count + 1), { expirationTtl: 3600 });
                kvRlOk = true;
            } catch (_kvErr) {
                return new Response(
                    JSON.stringify({ error: "Servicio de rate limiting temporalmente no disponible." }),
                    { status: 503, headers: RESPONSE_HEADERS }
                );
            }
        }

        if (!nativeRlOk && !kvRlOk) {
            return new Response(
                JSON.stringify({ error: "Servicio de rate limiting (ROTS_RL_UTXOS / ROTS_PEERS_KV) no disponible." }),
                { status: 503, headers: RESPONSE_HEADERS }
            );
        }

        const rpcUrl = env && typeof env.ROTS_RPC_URL === "string" ? env.ROTS_RPC_URL.trim() : "";
        if (!isAllowedRpcUrl(rpcUrl)) {
            return new Response(
                JSON.stringify({ error: "Gateway RPC remoto no configurado o rechazado por política anti-SSRF." }),
                { status: 503, headers: RESPONSE_HEADERS }
            );
        }

        // AUD10-A09: Aceptar ROTS_RPC_AUTH_TOKEN (estándar de tx.js y rots-node) con fallback a ROTS_RPC_TOKEN.
        const headers = { "Content-Type": "application/json" };
        const rpcToken = (env.ROTS_RPC_AUTH_TOKEN || env.ROTS_RPC_TOKEN || "").trim();
        if (rpcToken) {
            headers["Authorization"] = `Bearer ${rpcToken}`;
        }

        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 8000);
        try {
            const rpcRes = await fetch(rpcUrl, {
                method: "POST",
                headers,
                redirect: "error",
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    method: "rots_getUtxos",
                    params: [address],
                    id: 1
                }),
                signal: controller.signal
            });
            if (!rpcRes.ok) {
                return new Response(
                    JSON.stringify({ error: "Error consultando UTXOs en el nodo RPC remoto." }),
                    { status: 502, headers: RESPONSE_HEADERS }
                );
            }

            // AUD10-M01: Lectura acotada (256 KiB), validación JSON y filtrado de errores internos RPC.
            const rawText = await readBoundedText(rpcRes, 262144);
            if (rawText === null) {
                return new Response(
                    JSON.stringify({ error: "Respuesta upstream del nodo RPC excede el tamaño máximo permitido." }),
                    { status: 502, headers: RESPONSE_HEADERS }
                );
            }
            let rpcJson;
            try {
                rpcJson = JSON.parse(rawText);
            } catch (_parseErr) {
                return new Response(
                    JSON.stringify({ error: "Respuesta JSON inválida del nodo RPC upstream." }),
                    { status: 502, headers: RESPONSE_HEADERS }
                );
            }
            if (!rpcJson || typeof rpcJson !== "object" || rpcJson.error) {
                return new Response(
                    JSON.stringify({ error: "Error al consultar UTXOs en el nodo validador L1." }),
                    { status: 502, headers: RESPONSE_HEADERS }
                );
            }

            return new Response(
                JSON.stringify({ jsonrpc: "2.0", result: rpcJson.result, id: 1 }),
                { status: 200, headers: RESPONSE_HEADERS }
            );
        } finally {
            clearTimeout(timer);
        }
    } catch (_err) {
        return new Response(
            JSON.stringify({ error: "Error interno en Gateway UTXO." }),
            { status: 500, headers: RESPONSE_HEADERS }
        );
    }
}
