// ==============================================================================
// CLOUDFLARE PAGES FUNCTION: ESTADO DE RED GLOBAL Y ALTURA DE BLOQUES
// Endpoint: /api/network
// ==============================================================================

// AUD4-A11 / AUD10-B01 / AUD11-B01: Protección de validadores fundadores génesis y purga pura por TTL
const isGenesis = (v) => v && v.added_at === "Génesis";
const isVerifiedEntry = (v) => isGenesis(v) || (v && v.authenticated === true);

function purgeExpiredPeers(list, now) {
    const sevenDaysAgo = now - (7 * 24 * 60 * 60 * 1000);
    const twoHoursAgo = now - (2 * 60 * 60 * 1000);
    return list.filter(v => {
        if (isGenesis(v)) return true;
        const ttlCutoff = isVerifiedEntry(v) ? sevenDaysAgo : twoHoursAgo;
        return Boolean(v && v.last_seen && v.last_seen > ttlCutoff);
    });
}

const PEER_KEY_PREFIX = "peer:";
const PEER_VERIFIED_PREFIX = "peer:v:";
const PEER_UNVERIFIED_PREFIX = "peer:u:";
const MAX_KV_LIST_PAGES = 5;
const MAX_PEER_KEYS_SCAN = 200;
const KV_BULK_GET_LIMIT = 100;
const MAX_INDIVIDUAL_FALLBACK_KEYS = 25;
const MAX_DIRECTORY_PEERS = 100;
const MAX_UNVERIFIED_PEERS = 20;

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

async function listEntriesByPrefix(kv, prefix, maxKeys, excludePrefixes = [], seenEndpoints = new Set()) {
    const entries = [];
    const missingKeys = [];
    let cursor;
    let pages = 0;
    let scanned = 0;
    let accepted = 0;
    do {
        const page = await kv.list(cursor ? { prefix, cursor } : { prefix });
        pages += 1;
        const keys = Array.isArray(page && page.keys) ? page.keys : [];
        for (const k of keys) {
            if (accepted >= maxKeys || scanned >= MAX_PEER_KEYS_SCAN) break;
            scanned += 1;
            if (k && typeof k.name === "string" && excludePrefixes.some((p) => k.name.startsWith(p))) {
                continue;
            }
            const meta = k && k.metadata;
            if (meta && typeof meta === "object" && !Array.isArray(meta) && meta.onion) {
                const ep = String(meta.onion).trim().toLowerCase();
                if (!seenEndpoints.has(ep)) {
                    seenEndpoints.add(ep);
                    accepted += 1;
                    entries.push({
                        onion: ep,
                        weight: typeof meta.weight === "number" ? meta.weight : 0,
                        last_seen: meta.last_seen,
                        authenticated: meta.verified === true,
                        added_at: meta.is_genesis === true ? "Génesis" : undefined
                    });
                }
            } else if (k && typeof k.name === "string") {
                accepted += 1;
                missingKeys.push(k.name);
            }
        }
        cursor = (page && page.list_complete === false && pages < MAX_KV_LIST_PAGES && accepted < maxKeys && scanned < MAX_PEER_KEYS_SCAN)
            ? page.cursor
            : undefined;
    } while (cursor);

    if (missingKeys.length > 0) {
        const fallbackValues = await bulkGetJson(kv, missingKeys);
        for (const val of fallbackValues) {
            if (val && typeof val === "object" && !Array.isArray(val) && val.onion) {
                const ep = String(val.onion).trim().toLowerCase();
                val.onion = ep;
                if (!seenEndpoints.has(ep)) {
                    seenEndpoints.add(ep);
                    entries.push(val);
                }
            }
        }
    }
    return entries;
}

async function listAllPeerEntries(kv) {
    // AUD14-M08: Escanear primero verificados (peer:v:), luego no verificados (peer:u:),
    // y finalmente claves heredadas (peer:) excluyendo los nuevos prefijos.
    const seenEndpoints = new Set();
    const verified = await listEntriesByPrefix(kv, PEER_VERIFIED_PREFIX, MAX_DIRECTORY_PEERS, [], seenEndpoints);
    const unverified = await listEntriesByPrefix(kv, PEER_UNVERIFIED_PREFIX, MAX_UNVERIFIED_PEERS, [], seenEndpoints);
    const remainingScan = Math.max(0, MAX_PEER_KEYS_SCAN - verified.length - unverified.length);
    const legacy = remainingScan > 0
        ? await listEntriesByPrefix(
            kv,
            PEER_KEY_PREFIX,
            remainingScan,
            [PEER_VERIFIED_PREFIX, PEER_UNVERIFIED_PREFIX],
            seenEndpoints
        )
        : [];
    return verified.concat(unverified, legacy);
}

async function loadMergedValidators(kv, now) {
    const [perKeyEntries, legacyStored] = await Promise.all([
        listAllPeerEntries(kv),
        kv.get("registered_validators", { type: "json" })
    ]);
    const byEndpoint = new Map();
    if (Array.isArray(legacyStored)) {
        for (const entry of legacyStored) {
            if (entry && typeof entry === "object" && entry.onion) {
                const ep = String(entry.onion).trim().toLowerCase();
                entry.onion = ep;
                byEndpoint.set(ep, entry);
            }
        }
    }
    for (const entry of perKeyEntries) {
        const ep = String(entry.onion).trim().toLowerCase();
        entry.onion = ep;
        byEndpoint.set(ep, entry);
    }
    return purgeExpiredPeers(Array.from(byEndpoint.values()), now);
}

export async function onRequestGet(context) {
    const { env } = context;

    // AUD5-B10: Fail-closed ante indisponibilidad de KV y eliminación de telemetría estática hardcodeada
    if (!env || !env.ROTS_PEERS_KV) {
        return new Response(JSON.stringify({
            error: "Servicio de telemetría KV no configurado."
        }), {
            status: 503,
            headers: {
                "Content-Type": "application/json; charset=utf-8",
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "GET, OPTIONS",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store"
            }
        });
    }

    let height = 0;
    let blockHash = null;
    let peersCount = 0;
    let mempoolCount = 0;
    let totalBondedStake = null;

    try {
        const status = await env.ROTS_PEERS_KV.get("latest_network_status", { type: "json" });
        if (status && typeof status === "object") {
            if (typeof status.height === "number") height = status.height;
            if (typeof status.block_hash === "string") blockHash = status.block_hash;
            if (typeof status.total_bonded_stake === "string") totalBondedStake = status.total_bonded_stake;
        }

        // AUD12-M08 / AUD13-M02: Leer entradas individuales peer:* y aplicar cortes duros deterministas
        const activeValidators = enforceDirectoryCaps(await loadMergedValidators(env.ROTS_PEERS_KV, Date.now()));
        peersCount = activeValidators.length;

        const mempool = await env.ROTS_PEERS_KV.get("pending_mempool_txs", { type: "json" });
        if (Array.isArray(mempool)) mempoolCount = mempool.length;
    } catch (e) {
        console.error("Error leyendo network status:", e);
        return new Response(JSON.stringify({
            error: "Telemetría temporalmente no disponible."
        }), {
            status: 503,
            headers: {
                "Content-Type": "application/json; charset=utf-8",
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "GET, OPTIONS",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store"
            }
        });
    }

    return new Response(JSON.stringify({
        chain_id: "rots-mainnet-1",
        block_height: height,
        latest_block_hash: blockHash,
        active_validators: peersCount,
        mempool_size: mempoolCount,
        total_bonded_stake: totalBondedStake,
        pqc_schemes: ["ML-DSA-87", "Falcon-1024", "STARK/FRI-128"],
        timestamp: Date.now()
    }, null, 2), {
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, OPTIONS",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "public, max-age=5"
        }
    });
}

export async function onRequestOptions() {
    return new Response(null, {
        headers: {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
            "Access-Control-Max-Age": "86400"
        }
    });
}
