// ==============================================================================
// CLOUDFLARE PAGES FUNCTION: REGISTRO Y AUTO-DESCUBRIMIENTO DE NODOS ROTS
// Endpoint: /api/peers
// ==============================================================================

// AUD4-A11 / AUD10-B01: Protección de validadores fundadores génesis y purga pura por TTL
const isGenesis = (v) => v && v.added_at === "Génesis";
const isVerifiedEntry = (v) => isGenesis(v) || (v && v.authenticated === true);

function purgeExpiredPeers(list, now) {
    const sevenDaysAgo = now - (7 * 24 * 60 * 60 * 1000);
    const unverifiedCutoff = now - UNVERIFIED_PEER_TTL_MS;
    return list.filter(v => {
        if (isGenesis(v)) return true;
        const ttlCutoff = isVerifiedEntry(v) ? sevenDaysAgo : unverifiedCutoff;
        return Boolean(v && v.last_seen && v.last_seen > ttlCutoff);
    });
}

const PEER_KEY_PREFIX = "peer:";
const PEER_VERIFIED_PREFIX = "peer:v:";
const PEER_UNVERIFIED_PREFIX = "peer:u:";
const VERIFIED_PEER_TTL_SECONDS = 7 * 24 * 3600;
const UNVERIFIED_PEER_TTL_MS = 2 * 60 * 60 * 1000;
const UNVERIFIED_PEER_TTL_SECONDS = 7200;
const UNVERIFIED_ROTATION_AGE_MS = 30 * 60 * 1000;
const MAX_UNVERIFIED_PEERS_PER_IP = 2;
const MAX_KV_LIST_PAGES = 5;
const MAX_PEER_KEYS_SCAN = 200;
const KV_BULK_GET_LIMIT = 100;
const MAX_INDIVIDUAL_FALLBACK_KEYS = 25;
const MAX_DIRECTORY_PEERS = 100;
const MAX_UNVERIFIED_PEERS = 20;

function sanitizePublicValidatorEntry(entry) {
    if (!entry || typeof entry !== "object") return entry;
    const { source_hash: _sourceHash, ...publicEntry } = entry;
    return publicEntry;
}

async function hashClientBucket(bucket) {
    const enc = new TextEncoder();
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(String(bucket || "unknown"))));
    let hex = "";
    for (let i = 0; i < 8; i++) {
        hex += digest[i].toString(16).padStart(2, "0");
    }
    return hex;
}

function enforceDirectoryCaps(list) {
    const verified = [];
    const unverified = [];
    for (const entry of list) {
        if (isVerifiedEntry(entry)) {
            verified.push(entry);
        } else {
            unverified.push(entry);
        }
    }
    unverified.sort((a, b) => (Number(b && b.last_seen) || 0) - (Number(a && a.last_seen) || 0));
    const cappedUnverified = unverified.slice(0, MAX_UNVERIFIED_PEERS);
    return verified.concat(cappedUnverified).slice(0, MAX_DIRECTORY_PEERS);
}

async function bulkGetJson(kv, keyNames) {
    const results = [];
    for (let i = 0; i < keyNames.length; i += KV_BULK_GET_LIMIT) {
        const batch = keyNames.slice(i, i + KV_BULK_GET_LIMIT);
        if (batch.length === 0) continue;
        let fetched = false;
        try {
            const mapOrObj = await kv.get(batch, { type: "json" });
            if (mapOrObj instanceof Map) {
                for (const name of batch) {
                    results.push(mapOrObj.get(name));
                }
                fetched = true;
            } else if (mapOrObj && typeof mapOrObj === "object" && !Array.isArray(mapOrObj)) {
                for (const name of batch) {
                    results.push(mapOrObj[name]);
                }
                fetched = true;
            }
        } catch (_bulkErr) {
            fetched = false;
        }
        if (!fetched) {
            if (batch.length > MAX_INDIVIDUAL_FALLBACK_KEYS) {
                throw new Error(`Fallo en bulk-get KV y el lote excede el límite de fallback individual (${batch.length} > ${MAX_INDIVIDUAL_FALLBACK_KEYS}).`);
            }
            const values = await Promise.all(batch.map((name) => kv.get(name, { type: "json" })));
            results.push(...values);
        }
    }
    return results;
}

async function listKeysByPrefix(kv, prefix, maxKeys, excludePrefixes = []) {
    const keyNames = [];
    let cursor;
    let pages = 0;
    let scanned = 0;
    do {
        const page = await kv.list(cursor ? { prefix, cursor } : { prefix });
        pages += 1;
        const keys = Array.isArray(page && page.keys) ? page.keys : [];
        for (const k of keys) {
            if (keyNames.length >= maxKeys || scanned >= MAX_PEER_KEYS_SCAN) break;
            scanned += 1;
            if (k && typeof k.name === "string") {
                if (excludePrefixes.some((p) => k.name.startsWith(p))) continue;
                keyNames.push(k.name);
            }
        }
        cursor = (page && page.list_complete === false && pages < MAX_KV_LIST_PAGES && keyNames.length < maxKeys && scanned < MAX_PEER_KEYS_SCAN)
            ? page.cursor
            : undefined;
    } while (cursor);
    return keyNames;
}

async function listAllPeerEntries(kv) {
    // AUD14-M08: Escanear primero verificados (peer:v:), luego no verificados (peer:u:),
    // y finalmente claves heredadas (peer:) excluyendo los nuevos prefijos.
    const verifiedKeys = await listKeysByPrefix(kv, PEER_VERIFIED_PREFIX, MAX_DIRECTORY_PEERS);
    const unverifiedKeys = await listKeysByPrefix(kv, PEER_UNVERIFIED_PREFIX, MAX_UNVERIFIED_PEERS);
    const remainingScan = Math.max(0, MAX_PEER_KEYS_SCAN - verifiedKeys.length - unverifiedKeys.length);
    const legacyKeys = remainingScan > 0
        ? await listKeysByPrefix(kv, PEER_KEY_PREFIX, remainingScan, [PEER_VERIFIED_PREFIX, PEER_UNVERIFIED_PREFIX])
        : [];

    const orderedKeys = verifiedKeys.concat(unverifiedKeys, legacyKeys);
    const values = await bulkGetJson(kv, orderedKeys);
    const entries = [];
    const seenEndpoints = new Set();
    const keyNamesByEndpoint = new Map();
    for (let i = 0; i < orderedKeys.length; i++) {
        const keyName = orderedKeys[i];
        const val = values[i];
        if (val && typeof val === "object" && !Array.isArray(val) && val.onion) {
            const ep = String(val.onion).trim().toLowerCase();
            val.onion = ep;
            if (!keyNamesByEndpoint.has(ep)) {
                keyNamesByEndpoint.set(ep, new Set());
            }
            keyNamesByEndpoint.get(ep).add(keyName);
            if (!seenEndpoints.has(ep)) {
                seenEndpoints.add(ep);
                entries.push(val);
            }
        }
    }
    return { entries, keyNamesByEndpoint };
}

async function loadMergedValidators(kv, now) {
    const [perKeyResult, legacyStored] = await Promise.all([
        listAllPeerEntries(kv),
        kv.get("registered_validators", { type: "json" })
    ]);
    const perKeyEntries = perKeyResult.entries;
    const perKeyNamesByEndpoint = perKeyResult.keyNamesByEndpoint;
    const legacyList = Array.isArray(legacyStored) ? legacyStored : [];
    const legacyEndpoints = new Set();
    const perKeyEndpoints = new Set();
    const byEndpoint = new Map();
    for (const entry of legacyList) {
        if (entry && typeof entry === "object" && entry.onion) {
            const ep = String(entry.onion).trim().toLowerCase();
            entry.onion = ep;
            legacyEndpoints.add(ep);
            byEndpoint.set(ep, entry);
        }
    }
    for (const entry of perKeyEntries) {
        const ep = String(entry.onion).trim().toLowerCase();
        entry.onion = ep;
        perKeyEndpoints.add(ep);
        byEndpoint.set(ep, entry);
    }
    return {
        list: purgeExpiredPeers(Array.from(byEndpoint.values()), now),
        legacyList,
        legacyEndpoints,
        perKeyEndpoints,
        perKeyNamesByEndpoint
    };
}

export async function onRequestGet(context) {
    const { env } = context;
    
    // AUD6-B06: Fail-closed 503 si ROTS_PEERS_KV no está configurado o falla la lectura
    if (!env || !env.ROTS_PEERS_KV) {
        return new Response(JSON.stringify({
            error: "Directorio de pares (ROTS_PEERS_KV) no configurado en el servidor."
        }), {
            status: 503,
            headers: {
                "Content-Type": "application/json; charset=utf-8",
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store"
            }
        });
    }

    let validators = [];
    try {
        const merged = await loadMergedValidators(env.ROTS_PEERS_KV, Date.now());
        validators = enforceDirectoryCaps(merged.list);
    } catch (e) {
        console.error("Error leyendo ROTS_PEERS_KV:", e);
        return new Response(JSON.stringify({
            error: "Servicio de directorio de pares temporalmente no disponible."
        }), {
            status: 503,
            headers: {
                "Content-Type": "application/json; charset=utf-8",
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store"
            }
        });
    }

    const publicValidators = validators.map(sanitizePublicValidatorEntry);
    const peers = publicValidators.map(v => v.onion).filter(Boolean);

    const responsePayload = {
        network: "rots-mainnet",
        timestamp: Date.now(),
        total_peers: peers.length,
        peers: peers,
        validators: publicValidators
    };

    return new Response(JSON.stringify(responsePayload, null, 2), {
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "public, max-age=10"
        }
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
        // ALTA-06: Expandir compresión `::` a 8 hextets antes de recortar el prefijo /64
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

const ALLOWED_POST_ORIGIN = "https://rots-rotscorporation.pages.dev";
// AUD8-B02: Cabeceras de seguridad unificadas en todas las respuestas de onRequestPost
const POST_HEADERS = {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": ALLOWED_POST_ORIGIN,
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store"
};

export async function onRequestPost(context) {
    const { request, env } = context;

    // AUD7-A01: Fail-closed 503 si ROTS_PEERS_KV no está configurado (evita bypass de rate-limit y falsos 200 OK)
    if (!env || !env.ROTS_PEERS_KV) {
        return new Response(JSON.stringify({
            error: "Directorio de pares (ROTS_PEERS_KV) no configurado en el servidor."
        }), {
            status: 503,
            headers: POST_HEADERS
        });
    }

    try {
        const rawIp = request.headers.get("CF-Connecting-IP");
        const clientBucket = normalizeClientIpBucket(rawIp);

        // BAJA-04: Exigir Content-Type application/json para bloquear simple-requests cross-origin
        const ctHeader = (request.headers.get("Content-Type") || "").toLowerCase();
        if (!ctHeader.startsWith("application/json")) {
            return new Response(JSON.stringify({ error: "Content-Type debe ser application/json." }), {
                status: 415,
                headers: POST_HEADERS
            });
        }

        // MED-09 / MED-11: Límite estricto de tamaño de body (16 KiB) en streaming ANTES de parsear JSON
        const contentLen = Number(request.headers.get("Content-Length") || 0);
        if (contentLen > 16384) {
            return new Response(JSON.stringify({ error: "Cuerpo de solicitud demasiado grande (máx 16 KiB)." }), {
                status: 413,
                headers: POST_HEADERS
            });
        }

        // AUD10-M03: Rate-limiting atómico nativo (ROTS_RL_PEERS) con defensa secundaria / fallback KV por hora.
        // Fail-closed (503) ante fallo de ambos mecanismos.
        let nativeRlOk = false;
        const limiter = env && env.ROTS_RL_PEERS;
        if (limiter && typeof limiter.limit === "function") {
            try {
                const { success } = await limiter.limit({ key: clientBucket });
                if (!success) {
                    return new Response(JSON.stringify({ error: "Límite de solicitudes de registro excedido para esta IP/subred." }), {
                        status: 429,
                        headers: POST_HEADERS
                    });
                }
                nativeRlOk = true;
            } catch (_rlErr) {
                // Continúa al contador KV como defensa secundaria / fallback
            }
        }

        // AUD12-M07: Usar contador KV únicamente como fallback cuando el rate-limiter nativo (ROTS_RL_PEERS) no esté disponible o falle.
        let kvRlOk = false;
        if (!nativeRlOk && env && env.ROTS_PEERS_KV) {
            try {
                const ipKey = `rate_limit_${clientBucket}`;
                const ipCount = Number(await env.ROTS_PEERS_KV.get(ipKey)) || 0;
                if (ipCount >= 10) {
                    return new Response(JSON.stringify({ error: "Límite de solicitudes de registro excedido para esta IP/subred." }), {
                        status: 429,
                        headers: POST_HEADERS
                    });
                }
                await env.ROTS_PEERS_KV.put(ipKey, String(ipCount + 1), { expirationTtl: 3600 });
                kvRlOk = true;
            } catch (_kvErr) {
                return new Response(JSON.stringify({ error: "Servicio de rate limiting temporalmente no disponible." }), {
                    status: 503,
                    headers: POST_HEADERS
                });
            }
        }

        if (!nativeRlOk && !kvRlOk) {
            return new Response(JSON.stringify({ error: "Servicio de rate limiting (ROTS_RL_PEERS / ROTS_PEERS_KV) no disponible." }), {
                status: 503,
                headers: POST_HEADERS
            });
        }

        const rawText = await readBoundedText(request, 16384);
        if (rawText === null) {
            return new Response(JSON.stringify({ error: "Cuerpo de solicitud demasiado grande (máx 16 KiB)." }), {
                status: 413,
                headers: POST_HEADERS
            });
        }
        let body;
        try {
            body = JSON.parse(rawText);
        } catch (_parseErr) {
            return new Response(JSON.stringify({ error: "JSON malformado en el cuerpo de la solicitud." }), {
                status: 400,
                headers: POST_HEADERS
            });
        }
        if (!body || typeof body !== "object" || Array.isArray(body)) {
            return new Response(JSON.stringify({ error: "El cuerpo JSON debe ser un objeto." }), {
                status: 400,
                headers: POST_HEADERS
            });
        }
        let { onion, validator_key } = body;

        if (!onion || typeof onion !== "string") {
            return new Response(JSON.stringify({ error: "Endpoint de validador requerido." }), {
                status: 400,
                headers: POST_HEADERS
            });
        }

        onion = onion.trim().toLowerCase();
        // Validación estricta (AUD4-A11): solo Tor v3 canónico (56 chars base32) o IPv4 pública con puerto
        const endpointRegex = /^[a-z2-7]{56}\.onion:[0-9]{1,5}$|^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}:[0-9]{1,5}$/;
        if (!onion.includes(":")) {
            onion = `${onion}:9001`;
        }

        if (!endpointRegex.test(onion)) {
            return new Response(JSON.stringify({ error: "Formato de endpoint no permitido. Debe ser .onion v3 (56 chars base32) o IPv4 pública con puerto." }), {
                status: 400,
                headers: POST_HEADERS
            });
        }

        // Validación semántica estricta de puerto (1..65535) e IPv4 pública (anti-SSRF AUD4-A11)
        const lastColon = onion.lastIndexOf(":");
        const hostPart = onion.slice(0, lastColon);
        const portNum = Number(onion.slice(lastColon + 1));
        if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
            return new Response(JSON.stringify({ error: "Puerto inválido: debe estar entre 1 y 65535." }), {
                status: 400,
                headers: POST_HEADERS
            });
        }
        if (!hostPart.endsWith(".onion")) {
            const rawOctets = hostPart.split(".");
            // R2-M13: Rechazar octetos con ceros iniciales (bypass octal 012.0.0.1 / 0177.0.0.1)
            if (rawOctets.length !== 4 || rawOctets.some(o => /^0\d+/.test(o))) {
                return new Response(JSON.stringify({ error: "Dirección IPv4 no canónica (ceros iniciales prohibidos)." }), {
                    status: 400,
                    headers: POST_HEADERS
                });
            }
            const octets = rawOctets.map(Number);
            if (octets.some(o => !Number.isInteger(o) || o < 0 || o > 255)) {
                return new Response(JSON.stringify({ error: "Dirección IPv4 inválida: cada octeto debe estar entre 0 y 255." }), {
                    status: 400,
                    headers: POST_HEADERS
                });
            }
            const [a, b, c] = octets;
            const isPrivateOrReserved =
                a === 0 ||
                a === 10 ||
                a === 127 ||
                (a === 100 && b >= 64 && b <= 127) ||
                (a === 169 && b === 254) ||
                (a === 172 && b >= 16 && b <= 31) ||
                (a === 192 && b === 0 && (c === 0 || c === 2)) ||
                (a === 192 && b === 168) ||
                (a === 198 && (b === 18 || b === 19)) ||
                (a === 198 && b === 51 && c === 100) ||
                (a === 203 && b === 0 && c === 113) ||
                a >= 224;
            if (isPrivateOrReserved) {
                return new Response(JSON.stringify({ error: "Dirección IPv4 privada, loopback o reservada prohibida." }), {
                    status: 400,
                    headers: POST_HEADERS
                });
            }
            onion = `${octets.join(".")}:${portNum}`;
        }

        // Validación de la clave del validador (clave pública PQC canónica)
        // Se exige longitud mínima correspondiente a una clave pública PQC válida (Falcon-1024: 1793B / 3586 hex, ML-DSA-87: 2592B / 5184 hex)
        if (validator_key !== undefined && validator_key !== null && typeof validator_key !== "string") {
            return new Response(JSON.stringify({ error: "validator_key debe ser una cadena hexadecimal." }), {
                status: 400,
                headers: POST_HEADERS
            });
        }
        let cleanKey = (validator_key || "").trim().toLowerCase();
        if (cleanKey.length > 0 && !/^[0-9a-f]{3586,8772}$/.test(cleanKey)) {
            return new Response(JSON.stringify({ error: "validator_key inválido. Se espera clave pública PQC canónica completa (mínimo 3586 caracteres hex / 1793 bytes)." }), {
                status: 400,
                headers: POST_HEADERS
            });
        }

        // AUD-A03: Comparación en tiempo constante (SHA-256) para autorización de registro de identidad
        async function matchesBearerSecret(headerVal, secretVal) {
            if (!secretVal || typeof secretVal !== "string" || secretVal.length === 0) return false;
            const expected = `Bearer ${secretVal}`;
            const enc = new TextEncoder();
            const h1 = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(headerVal)));
            const h2 = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(expected)));
            let diff = 0;
            for (let i = 0; i < 32; i++) diff |= h1[i] ^ h2[i];
            return diff === 0 && headerVal.length === expected.length;
        }

        const authHeader = request.headers.get("Authorization") || "";
        const isAuthorizedRegistrar =
            (await matchesBearerSecret(authHeader, env.PEERS_REGISTER_SECRET)) ||
            (await matchesBearerSecret(authHeader, env.STATUS_UPDATE_SECRET));

        // AUD-A03 (Anti-Key-Squatting): No permitir asociar una `validator_key` del comité sin autorización verificada
        if (cleanKey.length > 0 && !isAuthorizedRegistrar) {
            return new Response(JSON.stringify({
                error: "Registrar una validator_key requiere autenticación verificada (Authorization: Bearer) para prevenir secuestro de claves del comité."
            }), {
                status: 401,
                headers: POST_HEADERS
            });
        }

        // CF-01: El endpoint HTTP de Cloudflare opera exclusivamente como servicio de descubrimiento P2P (Seed Discovery).
        // Ningún nodo puede auto-otorgarse peso de voto BFT mediante peticiones HTTP.
        const now = Date.now();
        const clientSourceHash = isAuthorizedRegistrar ? null : await hashClientBucket(clientBucket);
        const newEntry = {
            onion: onion,
            validator_key: cleanKey || null,
            signature: null,
            authenticated: isAuthorizedRegistrar,
            weight: 0,
            registered_at: new Date(now).toISOString(),
            last_seen: now,
            ...(clientSourceHash ? { source_hash: clientSourceHash } : {})
        };

        let list = [];
        let legacyList = [];
        let legacyEndpoints = new Set();
        let perKeyEndpoints = new Set();
        let perKeyNamesByEndpoint = new Map();
        try {
            // AUD12-M08 / AUD14-M08: Leer claves peer:v:, peer:u: y peer: legado sin Lost Update
            const merged = await loadMergedValidators(env.ROTS_PEERS_KV, now);
            list = merged.list;
            legacyList = merged.legacyList;
            legacyEndpoints = merged.legacyEndpoints;
            perKeyEndpoints = merged.perKeyEndpoints;
            perKeyNamesByEndpoint = merged.perKeyNamesByEndpoint;
        } catch (_kvReadErr) {
            return new Response(JSON.stringify({
                error: "Servicio de directorio temporalmente no disponible. Reintente en unos segundos."
            }), {
                status: 503,
                headers: POST_HEADERS
            });
        }

        // VULN-ROTS-014: Protección contra secuestro de identidad (Peer Hijacking).
        const existingKeyIndex = cleanKey ? list.findIndex(v => v.validator_key === cleanKey) : -1;
        if (existingKeyIndex !== -1 && String(list[existingKeyIndex].onion).trim().toLowerCase() !== onion) {
            return new Response(JSON.stringify({ 
                error: "Conflicto de identidad: validator_key ya registrada con un endpoint onion distinto." 
            }), {
                status: 403,
                headers: POST_HEADERS
            });
        }

        // Si ya existe la misma dirección onion, actualizamos solo bajo reglas anti-pinning (AUD9-M06)
        let savedEntry = newEntry;
        const existingIndex = list.findIndex(v => String(v.onion).trim().toLowerCase() === onion);
        if (existingIndex !== -1) {
            if (cleanKey && list[existingIndex].validator_key && list[existingIndex].validator_key !== cleanKey) {
                return new Response(JSON.stringify({
                    error: "Conflicto de identidad: el endpoint onion ya está asociado a otra validator_key."
                }), {
                    status: 403,
                    headers: POST_HEADERS
                });
            }
            // AUD9-M06: Impedir que solicitudes no autenticadas refresquen `last_seen` y congelen la purga TTL de 24h.
            if (!isAuthorizedRegistrar) {
                return new Response(JSON.stringify({
                    error: "El endpoint onion ya se encuentra registrado. Se requiere autenticación para renovar su vigencia."
                }), {
                    status: 409,
                    headers: POST_HEADERS
                });
            }
            list[existingIndex].last_seen = now;
            list[existingIndex].authenticated = true;
            if (cleanKey && !list[existingIndex].validator_key) {
                list[existingIndex].validator_key = cleanKey;
            }
            savedEntry = list[existingIndex];
        } else {
            // AUD-A03 / AUD17-A05 (Anti-Saturación): Limitar entradas no verificadas por IP/subred
            // y permitir rotación FIFO de la entrada más antigua si ya tiene > 30 min (o expiró).
            const evictPeerEntry = async (evicted) => {
                if (!evicted || !evicted.onion) return;
                const evictedEp = String(evicted.onion).trim().toLowerCase();
                const evictedKeys = perKeyNamesByEndpoint.get(evictedEp);
                if (evictedKeys) {
                    for (const keyToDelete of evictedKeys) {
                        await env.ROTS_PEERS_KV.delete(keyToDelete);
                    }
                } else if (perKeyEndpoints.has(evictedEp)) {
                    await env.ROTS_PEERS_KV.delete(`${PEER_UNVERIFIED_PREFIX}${evictedEp}`);
                    await env.ROTS_PEERS_KV.delete(`${PEER_KEY_PREFIX}${evictedEp}`);
                }
                if (legacyEndpoints.has(evictedEp)) {
                    const updatedLegacy = legacyList.filter(
                        (entry) => !(entry && typeof entry === "object" && entry.onion && String(entry.onion).trim().toLowerCase() === evictedEp)
                    );
                    if (updatedLegacy.length === 0) {
                        await env.ROTS_PEERS_KV.delete("registered_validators");
                    } else {
                        await env.ROTS_PEERS_KV.put("registered_validators", JSON.stringify(updatedLegacy));
                    }
                    legacyList = updatedLegacy;
                    legacyEndpoints.delete(evictedEp);
                }
            };

            if (!isAuthorizedRegistrar) {
                const unverifiedEntries = list.filter(v => !isVerifiedEntry(v));
                const fromSameIpCount = unverifiedEntries.filter(v => v.source_hash && v.source_hash === clientSourceHash).length;
                if (fromSameIpCount >= MAX_UNVERIFIED_PEERS_PER_IP) {
                    return new Response(JSON.stringify({
                        error: `Límite de nodos temporales no verificados alcanzado para esta IP/subred (máximo ${MAX_UNVERIFIED_PEERS_PER_IP}).`
                    }), {
                        status: 429,
                        headers: POST_HEADERS
                    });
                }
                if (unverifiedEntries.length >= MAX_UNVERIFIED_PEERS) {
                    let oldestIdx = -1;
                    let oldestSeen = Infinity;
                    for (let i = 0; i < list.length; i++) {
                        const candidate = list[i];
                        if (isVerifiedEntry(candidate)) continue;
                        const seen = Number(candidate && candidate.last_seen);
                        const effectiveSeen = Number.isFinite(seen) ? seen : 0;
                        if (effectiveSeen < oldestSeen) {
                            oldestSeen = effectiveSeen;
                            oldestIdx = i;
                        }
                    }
                    const canRotate = oldestIdx !== -1 && (oldestSeen <= now - UNVERIFIED_ROTATION_AGE_MS || oldestSeen <= now - UNVERIFIED_PEER_TTL_MS);
                    if (!canRotate) {
                        return new Response(JSON.stringify({
                            error: "Cupo temporal de nodos no verificados saturado (máximo 20). Autentique su validador o reintente cuando las entradas antiguas sean elegibles para rotación."
                        }), {
                            status: 429,
                            headers: POST_HEADERS
                        });
                    }
                    const [evicted] = list.splice(oldestIdx, 1);
                    await evictPeerEntry(evicted);
                }
            }

            // Límite máximo de 100 validadores en el directorio
            if (list.length >= MAX_DIRECTORY_PEERS) {
                // AUD13-A04: Si el solicitante está autorizado, desalojar la entrada no verificada con menor last_seen
                let purgeIndex = -1;
                if (isAuthorizedRegistrar) {
                    let oldestLastSeen = Infinity;
                    for (let i = 0; i < list.length; i++) {
                        const candidate = list[i];
                        if (isVerifiedEntry(candidate)) continue;
                        const seen = Number(candidate && candidate.last_seen);
                        const effectiveSeen = Number.isFinite(seen) ? seen : 0;
                        if (effectiveSeen < oldestLastSeen) {
                            oldestLastSeen = effectiveSeen;
                            purgeIndex = i;
                        }
                    }
                }
                if (purgeIndex !== -1) {
                    const [evicted] = list.splice(purgeIndex, 1);
                    await evictPeerEntry(evicted);
                } else {
                    return new Response(JSON.stringify({ 
                        error: "Directorio de validadores saturado con nodos activos verificados." 
                    }), {
                        status: 429,
                        headers: POST_HEADERS
                    });
                }
            }

            list.push(newEntry);
        }

        // AUD12-M08 / AUD13-M01 / AUD14-M08: Almacenar cada par bajo prefijo separado peer:v: o peer:u: con TTL nativo y metadata compacta (<= 512B)
        const normalizedOnion = onion.toLowerCase();
        const targetPrefix = isVerifiedEntry(savedEntry) ? PEER_VERIFIED_PREFIX : PEER_UNVERIFIED_PREFIX;
        const peerKey = `${targetPrefix}${normalizedOnion}`;
        const ttlSeconds = isVerifiedEntry(savedEntry) ? VERIFIED_PEER_TTL_SECONDS : UNVERIFIED_PEER_TTL_SECONDS;
        const peerMetadata = {
            onion: savedEntry.onion,
            weight: savedEntry.weight,
            last_seen: savedEntry.last_seen,
            verified: isVerifiedEntry(savedEntry),
            is_genesis: isGenesis(savedEntry),
            has_validator_key: !!(savedEntry.validator_key && savedEntry.validator_key.length > 0)
        };
        const putOptions = isGenesis(savedEntry)
            ? { metadata: peerMetadata }
            : { expirationTtl: ttlSeconds, metadata: peerMetadata };
        await env.ROTS_PEERS_KV.put(peerKey, JSON.stringify(savedEntry), putOptions);
        // AUD14-M08: Si existía bajo otro prefijo (peer:u: o peer: legado), eliminar la clave anterior
        const previousKeys = perKeyNamesByEndpoint.get(normalizedOnion);
        if (previousKeys) {
            for (const oldKey of previousKeys) {
                if (oldKey !== peerKey) {
                    await env.ROTS_PEERS_KV.delete(oldKey);
                }
            }
        }
        // AUD15-B05: Purgar también de registered_validators legado si existía allí
        if (legacyEndpoints.has(normalizedOnion)) {
            const updatedLegacy = legacyList.filter(
                (entry) => !(entry && typeof entry === "object" && entry.onion && String(entry.onion).trim().toLowerCase() === normalizedOnion)
            );
            if (updatedLegacy.length === 0) {
                await env.ROTS_PEERS_KV.delete("registered_validators");
            } else {
                await env.ROTS_PEERS_KV.put("registered_validators", JSON.stringify(updatedLegacy));
            }
        }

        // VULN-ROTS-014 / B-09: Comparación en tiempo constante (SHA-256) para secreto administrativo
        if (body.height !== undefined) {
            const authHeader = request.headers.get("Authorization") || "";
            const expectedSecret = env.STATUS_UPDATE_SECRET;
            if (expectedSecret) {
                const enc = new TextEncoder();
                const h1 = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(authHeader)));
                const h2 = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(`Bearer ${expectedSecret}`)));
                let diff = 0;
                for (let i = 0; i < 32; i++) diff |= h1[i] ^ h2[i];
                if (diff === 0 && authHeader.length === (`Bearer ${expectedSecret}`).length) {
                    const h = Number(body.height);
                    if (!Number.isSafeInteger(h) || h <= 0) {
                        return new Response(JSON.stringify({
                            error: "height inválido: debe ser un entero positivo seguro."
                        }), {
                            status: 400,
                            headers: POST_HEADERS
                        });
                    }
                    let validatedBlockHash = "";
                    if (body.block_hash !== undefined && body.block_hash !== null) {
                        if (typeof body.block_hash !== "string") {
                            return new Response(JSON.stringify({
                                error: "block_hash inválido: debe ser una cadena hexadecimal de 64 a 128 caracteres."
                            }), {
                                status: 400,
                                headers: POST_HEADERS
                            });
                        }
                        const candidateHash = body.block_hash.trim();
                        if (candidateHash.length > 0) {
                            if (!/^[0-9a-fA-F]{64,128}$/.test(candidateHash)) {
                                return new Response(JSON.stringify({
                                    error: "block_hash inválido: debe ser hexadecimal de 64 a 128 caracteres."
                                }), {
                                    status: 400,
                                    headers: POST_HEADERS
                                });
                            }
                            validatedBlockHash = candidateHash.toLowerCase();
                        }
                    }
                    const status = {
                        height: h,
                        block_hash: validatedBlockHash,
                        updated_at: new Date().toISOString()
                    };
                    await env.ROTS_PEERS_KV.put("latest_network_status", JSON.stringify(status));
                }
            }
        }

        return new Response(JSON.stringify({
            success: true,
            authenticated: isAuthorizedRegistrar,
            message: isAuthorizedRegistrar
                ? "¡Validador verificado y alistado con éxito en el Directorio de Cloudflare!"
                : "Nodo público registrado temporalmente (no verificado, TTL 2h). Autentique su validador para registro verificado.",
            entry: sanitizePublicValidatorEntry(savedEntry)
        }), {
            status: 200,
            headers: POST_HEADERS
        });
    } catch (_err) {
        return new Response(JSON.stringify({ error: "Error interno procesando la solicitud." }), {
            status: 500,
            headers: POST_HEADERS
        });
    }
}

export async function onRequestOptions() {
    return new Response(null, {
        headers: {
            "Access-Control-Allow-Origin": ALLOWED_POST_ORIGIN,
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization",
            "Access-Control-Max-Age": "86400"
        }
    });
}
