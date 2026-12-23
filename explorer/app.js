    let RPC_URL = localStorage.getItem("rots_rpc_url") || "http://127.0.0.1:8545";
    document.getElementById("rpcEndpointInput").value = RPC_URL;

    function updateRpcUrl(val) {
        const trimmed = String(val || "").trim();
        let parsed;
        try {
            parsed = new URL(trimmed);
        } catch (_) {
            document.getElementById("rpcEndpointInput").value = RPC_URL;
            return;
        }
        if (parsed.protocol !== "http:" || (parsed.hostname !== "127.0.0.1" && parsed.hostname !== "localhost")) {
            document.getElementById("rpcEndpointInput").value = RPC_URL;
            return;
        }
        RPC_URL = parsed.origin;
        localStorage.setItem("rots_rpc_url", RPC_URL);
        document.getElementById("rpcEndpointInput").value = RPC_URL;
        fetchNetworkState();
    }

    async function rpcQuery(method, params = []) {
        try {
            const ctrl = new AbortController();
            const tid = setTimeout(() => ctrl.abort(), 4000);
            const response = await fetch(RPC_URL, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    method: method,
                    params: params,
                    id: 1
                }),
                signal: ctrl.signal
            });
            clearTimeout(tid);
            const data = await response.json();
            return data.result;
        } catch (err) {
            return null;
        }
    }

    function escapeHtml(value) {
        return String(value ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function parseRotsToAllianzBigInt(amountStr) {
        const clean = String(amountStr || "").trim();
        if (!/^\d+(?:\.\d{1,18})?$/.test(clean)) {
            return null;
        }
        const [wholePart, fracPart = ""] = clean.split(".");
        const paddedFrac = fracPart.padEnd(18, "0");
        const val = BigInt(wholePart) * 1000000000000000000n + BigInt(paddedFrac);
        return val > 0n ? val : null;
    }

    function computeCanonicalSupply(height) {
        const TOTAL_DAYS = 8700;
        const BLOCKS_PER_DAY = 21600;
        const MAX_SUPPLY = 100000000;
        const totalBlocks = 187920000;

        const h = Number(height);
        if (h <= 0) return "0.00";
        if (h >= totalBlocks) return "100,000,000.00";

        function S(day) {
            if (day <= 0) return 0;
            if (day >= TOTAL_DAYS) return MAX_SUPPLY;
            const ratio = day / TOTAL_DAYS;
            return MAX_SUPPLY * Math.sqrt(1 - Math.pow(1 - ratio, 2));
        }

        const day = Math.floor((h - 1) / BLOCKS_PER_DAY) + 1;
        if (day > TOTAL_DAYS) return "100,000,000.00";

        const sPrevDay = S(day - 1);
        const sCurrDay = S(day);
        const dayEmission = sCurrDay - sPrevDay;
        const rewardPerBlock = dayEmission / BLOCKS_PER_DAY;
        const blocksToday = h - ((day - 1) * BLOCKS_PER_DAY);

        const currentSupply = sPrevDay + (blocksToday * rewardPerBlock);
        const clamped = Math.min(currentSupply, MAX_SUPPLY);

        return clamped.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    }

    async function fetchNetworkState() {
        const height = await rpcQuery("rots_blockNumber");
        const netInfo = await rpcQuery("rots_getNetworkInfo");

        const dot = document.getElementById("statusDot");
        const statusMsg = document.getElementById("statusMessage");

        if (height !== null) {
            latestKnownHeight = height;
            dot.className = "status-dot online";
            statusMsg.innerText = `Activo · #${height}`;
            statusMsg.style.color = "var(--gold-accent)";
            document.getElementById("statHeight").innerText = `#${height}`;
            document.getElementById("statSupply").innerText = `${computeCanonicalSupply(height)} ROTS`;

            if (document.getElementById("view-monetary") && document.getElementById("view-monetary").classList.contains("active")) {
                renderMonetaryCurve();
            }

            if (netInfo) {
                try {
                    const parsed = typeof netInfo === "string" ? JSON.parse(netInfo) : netInfo;
                    document.getElementById("statMempool").innerText = `${parsed.mempool_size || 0} Tx`;
                    const vCount = parsed.committee_size || 1;
                    document.getElementById("statValidators").innerText = `${vCount} ${vCount === 1 ? 'Nodo' : 'Nodos'}`;
                    const qThreshold = Math.floor((vCount * 2) / 3) + 1;
                    const subEl = document.getElementById("statValidatorsSub");
                    if (subEl) subEl.innerText = `Quórum BFT: ${qThreshold} de ${vCount} votos`;
                    updateCommitteeGridCount(vCount);
                } catch(e) {}
            }

            const rawBlocks = await rpcQuery("rots_getLatestBlocks", ["8"]);
            if (rawBlocks) {
                try {
                    const list = typeof rawBlocks === "string" ? JSON.parse(rawBlocks) : rawBlocks;
                    drawBlocksTable(list);
                } catch(e) {}
            }
        } else {
            // Si el nodo local no responde, consultar el Gateway de Cloudflare (/api/network)
            try {
                const netRes = await fetch("/api/network").catch(() => null);
                if (netRes && netRes.ok) {
                    const netData = await netRes.json();
                    dot.className = "status-dot online";
                    dot.style.background = "#00d2ff";
                    dot.style.boxShadow = "0 0 8px #00d2ff";
                    statusMsg.innerText = `Red Global · #${netData.block_height || 1}`;
                    statusMsg.style.color = "#00d2ff";
                    const hNow = netData.block_height || 1;
                    latestKnownHeight = hNow;
                    document.getElementById("statHeight").innerText = `#${hNow}`;
                    document.getElementById("statSupply").innerText = `${computeCanonicalSupply(hNow)} ROTS`;
                    if (document.getElementById("view-monetary") && document.getElementById("view-monetary").classList.contains("active")) {
                        renderMonetaryCurve();
                    }
                    document.getElementById("statMempool").innerText = `${netData.mempool_size || 0} Tx`;
                    const vCount = netData.active_validators || 1;
                    document.getElementById("statValidators").innerText = `${vCount} ${vCount === 1 ? 'Nodo' : 'Nodos'}`;
                    const subEl = document.getElementById("statValidatorsSub");
                    if (subEl) subEl.innerText = `Quórum BFT: ${Math.floor((vCount * 2) / 3) + 1} de ${vCount} votos`;
                    return;
                }
            } catch (_) {}

            dot.className = "status-dot";
            dot.style.background = "";
            dot.style.boxShadow = "";
            statusMsg.innerText = "Desconectado";
            statusMsg.style.color = "var(--text-dim)";
        }
    }

    function drawBlocksTable(blocks) {
        const tbody = document.getElementById("blocksTableBody");
        if (!blocks || blocks.length === 0) return;

        tbody.innerHTML = "";
        blocks.forEach(b => {
            const tr = document.createElement("tr");
            const height = b.header?.height || b.height || 0;
            const hash = String(b.block_hash || b.hash || b.header?.parent_hash || "");
            const shortHash = hash.length > 24 ? hash.substring(0, 14) + "..." + hash.substring(hash.length - 14) : hash;
            tr.style.cursor = "pointer";
            tr.title = "Haz clic para ver los detalles criptográficos de este bloque";
            tr.onclick = () => openBlockModal(height);
            tr.innerHTML = `
                <td class="rots-u-101">#${escapeHtml(height)}</td>
                <td><span class="mono-code" title="${escapeHtml(hash)}">${escapeHtml(shortHash)}</span></td>
                <td class="rots-u-102">Vista ${escapeHtml(b.header?.view || b.view || 0)}</td>
                <td class="rots-u-103">${escapeHtml(b.transactions ? b.transactions.length : (b.tx_count || 1))} Tx</td>
                <td><span class="chip-tag active">Certificado BFT</span></td>
            `;
            tbody.appendChild(tr);
        });
    }

    async function openBlockModal(heightOrHash) {
        const modal = document.getElementById("blockModal");
        const title = document.getElementById("modalBlockTitle");
        const subtitle = document.getElementById("modalBlockSubtitle");
        const body = document.getElementById("modalBlockBody");

        modal.classList.add("active");
        title.innerText = `Cargando Bloque ${heightOrHash}...`;
        body.innerHTML = `<p class="rots-u-104">Consultando estado y transacciones al nodo RPC...</p>`;

        let blockData = null;
        if (typeof heightOrHash === "number" || (!isNaN(heightOrHash) && String(heightOrHash).length < 20)) {
            blockData = await rpcQuery("rots_getBlockByNumber", [String(heightOrHash), "true"]);
        } else {
            blockData = await rpcQuery("rots_getBlockByHash", [String(heightOrHash), "true"]);
        }

        if (!blockData) {
            title.innerText = `Bloque ${heightOrHash}`;
            body.innerHTML = `<p class="rots-u-105">No se encontró el bloque solicitado en el nodo RPC.</p>`;
            return;
        }

        let b;
        try {
            b = typeof blockData === "string" ? JSON.parse(blockData) : blockData;
        } catch (_parseErr) {
            title.innerText = `Bloque ${heightOrHash}`;
            body.textContent = "Error: respuesta JSON malformada recibida del nodo RPC.";
            return;
        }
        const bHeight = b.height ?? b.header?.height ?? 0;
        const bView = b.view ?? b.header?.view ?? 0;
        const bHash = b.block_hash || b.hash || "No disponible";
        const pHash = b.parent_hash || b.header?.parent_hash || "Génesis (0x0)";
        const prop = b.proposer || b.header?.proposer || "Comité Canónico";
        const txRoot = b.tx_merkle_root || b.header?.tx_merkle_root || "Merkle Tree 512";
        const stateRoot = b.state_root || b.header?.state_root || "UTXO Set 512";
        const ts = b.timestamp || b.header?.timestamp || 0;
        const tsFormatted = ts > 0 ? new Date(ts * 1000).toLocaleString() : "Octubre 2026";
        const txs = b.transactions || [];

        title.innerText = `Bloque #${bHeight}`;
        subtitle.innerText = `Vista ${bView} · Consenso 2-Chain HotStuff BFT · Sellado Definitivo`;

        let txsHtml = "";
        if (txs.length > 0) {
            txsHtml = `<div class="rots-u-106">
                <div class="rots-u-107">
                    Transacciones en Bloque (${txs.length})
                </div>`;
            txs.forEach((tx, idx) => {
                const txId = typeof tx === "string" ? tx : (tx.tx_id || `Tx #${idx + 1}`);
                const isCb = tx.is_coinbase ? `<span class="chip-tag active rots-u-108">Coinbase (Minado)</span>` : `<span class="chip-tag rots-u-108">Transferencia PQC</span>`;
                txsHtml += `
                    <div class="rots-u-109">
                        <div class="rots-u-110">
                            <span class="rots-u-111">#${idx + 1} ${isCb}</span>
                        </div>
                        <div class="mono-code rots-u-112">${escapeHtml(txId)}</div>
                    </div>
                `;
            });
            txsHtml += `</div>`;
        }

        body.innerHTML = `
            <div class="meta-field-row">
                <span class="meta-field-label">Hash Criptográfico (BLAKE3-512)</span>
                <span class="meta-field-val">${escapeHtml(bHash)}</span>
            </div>
            <div class="meta-field-row">
                <span class="meta-field-label">Hash Bloque Padre</span>
                <span class="meta-field-val">${escapeHtml(pHash)}</span>
            </div>
            <div class="meta-field-row">
                <span class="meta-field-label">Proponente del Bloque</span>
                <span class="meta-field-val">${escapeHtml(prop)}</span>
            </div>
            <div class="rots-u-113">
                <div class="meta-field-row">
                    <span class="meta-field-label">Merkle Root (CVE-2012-2459 Immune)</span>
                    <span class="meta-field-val">${escapeHtml(txRoot)}</span>
                </div>
                <div class="meta-field-row">
                    <span class="meta-field-label">State Root UTXO</span>
                    <span class="meta-field-val">${escapeHtml(stateRoot)}</span>
                </div>
            </div>
            <div class="meta-field-row">
                <span class="meta-field-label">Marca de Tiempo</span>
                <span class="meta-field-val">${escapeHtml(tsFormatted)} (${escapeHtml(ts)})</span>
            </div>
            ${txsHtml}
        `;
    }

    function closeBlockModal() {
        const modal = document.getElementById("blockModal");
        if (modal) modal.classList.remove("active");
    }

    async function handleUniversalSearch() {
        const query = document.getElementById("universalSearchInput").value.trim();
        if (!query) return;

        // Si es un número, buscar directamente por altura
        if (!isNaN(query) && query.length < 15) {
            openBlockModal(Number(query));
            return;
        }

        // Si tiene 128 caracteres hexadecimales, buscar por block hash o dirección de billetera
        if (query.length === 128 || query.length === 130) {
            const block = await rpcQuery("rots_getBlockByHash", [query, "true"]);
            if (block) {
                openBlockModal(query);
                return;
            }

            // Probar como dirección de billetera
            const bal = await rpcQuery("rots_getBalance", [query]);
            if (bal) {
                activateView('balance', document.querySelectorAll('.nav-item')[2]);
                document.getElementById("checkAddressInput").value = query;
                queryBalance();
                return;
            }
        }

        alert("No se encontró ningún bloque ni dirección correspondiente al criterio de búsqueda.");
    }

    window.addEventListener("keydown", (e) => {
        if (e.key === "Escape") closeBlockModal();
    });

    let currentActiveValidatorsCount = 1;

    function updateCommitteeGridCount(count) {
        if (count && count !== currentActiveValidatorsCount) {
            currentActiveValidatorsCount = count;
            populateCommitteeGrid();
        }
    }

    function populateCommitteeGrid() {
        const grid = document.getElementById("committeeGrid");
        if (!grid) return;
        grid.innerHTML = "";
        const total = currentActiveValidatorsCount || 1;
        for (let i = 1; i <= total; i++) {
            const card = document.createElement("div");
            card.className = "validator-item";
            card.innerHTML = `
                <div class="val-top">
                    <span class="val-id">Validador #${i}</span>
                    <span class="chip-tag active">En Consenso</span>
                </div>
                <div class="val-desc">HotStuff BFT Dual-Chain</div>
                <div class="val-algo">ML-DSA-87 + Falcon-1024</div>
            `;
            grid.appendChild(card);
        }
    }

    async function queryBalance() {
        const addr = document.getElementById("checkAddressInput").value.trim();
        if (!addr) {
            alert("Por favor ingresa una dirección Hash512 válida.");
            return;
        }

        const res = await rpcQuery("rots_getBalance", [addr]);
        const card = document.getElementById("balanceDisplayCard");
        const text = document.getElementById("balanceAmountText");

        if (res !== null) {
            try {
                const parsed = typeof res === "string" ? JSON.parse(res) : res;
                text.innerText = `${parsed.formatted || parsed.atomic || 0} ROTS`;
            } catch(e) {
                text.innerText = `${res} ROTS`;
            }
            card.style.display = "block";
        } else {
            alert("No fue posible establecer conexión con el nodo RPC.");
        }
    }

    // ==============================================================================
    // BILLETERA WEB & TRANSFERENCIAS DIRECTAS
    // ==============================================================================

    // Bóveda encapsulada en closure privado: jamás expone `secretKeyHex` ni contraseñas en `window`.
    const _walletVault = (() => {
        let _active = null;
        let _pendingBackup = null;
        return {
            setActive(data) {
                _active = {
                    address: String(data.address),
                    publicKeyHex: String(data.publicKeyHex),
                    secretKeyHex: String(data.secretKeyHex),
                    scheme: String(data.scheme || "ML-DSA-87")
                };
            },
            isUnlocked() {
                return Boolean(_active && _active.secretKeyHex);
            },
            getAddress() {
                return _active ? _active.address : null;
            },
            async signTx(params) {
                if (!_active || !_active.secretKeyHex) {
                    throw new Error("La billetera está bloqueada.");
                }
                return await wasmSignTransaction({
                    secret_key: _active.secretKeyHex,
                    public_key: _active.publicKeyHex,
                    scheme: _active.scheme || "mldsa87",
                    recipient: params.recipient,
                    amount_allianz: params.amount_allianz,
                    fee_allianz: params.fee_allianz,
                    utxos: params.utxos,
                    shard_id: Number.isInteger(params.shard_id) && params.shard_id >= 0 ? params.shard_id : 0
                });
            },
            setPendingBackup(address, keystore) {
                _pendingBackup = { address: String(address), keystore: String(keystore) };
            },
            getPendingBackup() {
                return _pendingBackup ? { address: _pendingBackup.address, keystore: _pendingBackup.keystore } : null;
            },
            clearPendingBackup() {
                if (_pendingBackup) {
                    _pendingBackup.address = "";
                    _pendingBackup.keystore = "";
                }
                _pendingBackup = null;
            },
            clearAll() {
                if (_active) {
                    _active.secretKeyHex = "";
                    _active.publicKeyHex = "";
                    _active.address = "";
                }
                _active = null;
                this.clearPendingBackup();
            }
        };
    })();

    window.addEventListener("beforeunload", () => {
        _walletVault.clearAll();
    });

    function switchWalletTab(tab) {
        const btnUnlock = document.getElementById("btnTabUnlockWallet");
        const btnCreate = document.getElementById("btnTabCreateWallet");
        const boxUnlock = document.getElementById("walletUnlockBox");
        const boxCreate = document.getElementById("walletCreateBox");

        if (tab === 'unlock') {
            btnUnlock.className = "btn-prime";
            btnCreate.className = "btn-ghost";
            boxUnlock.style.display = "block";
            boxCreate.style.display = "none";
        } else {
            btnUnlock.className = "btn-ghost";
            btnCreate.className = "btn-prime";
            boxUnlock.style.display = "none";
            boxCreate.style.display = "block";
        }
    }

    function bufToHex(buffer) {
        return Array.from(new Uint8Array(buffer)).map(b => b.toString(16).padStart(2, '0')).join('');
    }

    function hexToBuf(hex) {
        const bytes = new Uint8Array(hex.length / 2);
        for (let i = 0; i < hex.length; i += 2) {
            bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
        }
        return bytes;
    }

    let rotsWasmInstance = null;

    async function initRotsWasm() {
        if (rotsWasmInstance) return rotsWasmInstance;
        const res = await fetch("rots_wasm.wasm");
        if (!res.ok) throw new Error("No se pudo cargar rots_wasm.wasm (HTTP " + res.status + ")");
        const bytes = await res.arrayBuffer();
        const EXPECTED_WASM_SHA256 = "60602bb04b45a8c511a9a0557a6bcaf202d6cb4cdb237e848b0db023cf958309";
        if (!crypto || !crypto.subtle) {
            throw new Error("Contexto seguro (HTTPS o localhost) obligatorio para verificar la integridad SHA-256 de rots_wasm.wasm.");
        }
        const digestBuf = await crypto.subtle.digest("SHA-256", bytes);
        const actualHex = Array.from(new Uint8Array(digestBuf)).map(b => b.toString(16).padStart(2, "0")).join("");
        if (actualHex !== EXPECTED_WASM_SHA256) {
            throw new Error("Integridad SHA-256 de rots_wasm.wasm inválida (esperado " + EXPECTED_WASM_SHA256 + ", recibido " + actualHex + ")");
        }
        let exportedMemory = null;
        const importObject = {
            env: {
                rots_env_getrandom(ptr, len) {
                    if (!exportedMemory || len < 0) return 1;
                    try {
                        const buf = new Uint8Array(exportedMemory.buffer, ptr, len);
                        const CHUNK = 65536;
                        for (let offset = 0; offset < buf.length; offset += CHUNK) {
                            crypto.getRandomValues(buf.subarray(offset, Math.min(offset + CHUNK, buf.length)));
                        }
                        return 0;
                    } catch (_) {
                        return 2;
                    }
                }
            }
        };
        const { instance } = await WebAssembly.instantiate(bytes, importObject);
        exportedMemory = instance.exports.memory;
        rotsWasmInstance = instance.exports;
        console.log("[ROTS WASM] Motor criptográfico poscuántico L1 (ML-DSA-87 / Falcon-1024) cargado con éxito en el navegador.");
        return rotsWasmInstance;
    }

    async function wasmGenerateWallet(schemeId = 0) {
        const wasm = await initRotsWasm();
        if (!wasm) throw new Error("Módulo WebAssembly no disponible");
        const resPtr = wasm.rots_c_generate_wallet(schemeId);
        if (!resPtr) throw new Error("Error de asignación en memoria WebAssembly");
        const view = new DataView(wasm.memory.buffer);
        const len = view.getUint32(resPtr, true);
        const bytes = new Uint8Array(wasm.memory.buffer, resPtr + 4, len);
        let jsonStr;
        try {
            jsonStr = new TextDecoder().decode(bytes);
        } finally {
            bytes.fill(0);
            wasm.rots_wasm_free(resPtr, len + 4);
        }
        const parsed = JSON.parse(jsonStr);
        if (parsed.error) throw new Error(parsed.error);
        return parsed;
    }

    async function wasmGetAddress(publicKeyHex) {
        const wasm = await initRotsWasm();
        if (!wasm) throw new Error("Módulo WebAssembly no disponible");
        if (typeof wasm.rots_c_get_address !== "function") {
            throw new Error("Función rots_c_get_address no exportada por rots_wasm.wasm");
        }
        const cleanHex = String(publicKeyHex || "").trim().replace(/^0x/i, "");
        if (!cleanHex || cleanHex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleanHex)) {
            throw new Error("Clave pública hexadecimal inválida.");
        }
        const pkBytes = hexToBuf(cleanHex);
        const ptr = wasm.rots_wasm_alloc(pkBytes.length);
        if (!ptr) throw new Error("Error de asignación en memoria WebAssembly");
        let resPtr = 0;
        try {
            new Uint8Array(wasm.memory.buffer, ptr, pkBytes.length).set(pkBytes);
            resPtr = wasm.rots_c_get_address(ptr, pkBytes.length);
        } finally {
            new Uint8Array(wasm.memory.buffer, ptr, pkBytes.length).fill(0);
            wasm.rots_wasm_free(ptr, pkBytes.length);
        }
        if (!resPtr) throw new Error("Error al derivar dirección desde WebAssembly");

        const view = new DataView(wasm.memory.buffer);
        const len = view.getUint32(resPtr, true);
        const bytes = new Uint8Array(wasm.memory.buffer, resPtr + 4, len);
        let resJson;
        try {
            resJson = new TextDecoder().decode(bytes);
        } finally {
            bytes.fill(0);
            wasm.rots_wasm_free(resPtr, len + 4);
        }
        const parsed = JSON.parse(resJson);
        if (parsed.error) throw new Error(parsed.error);
        if (!parsed.address || typeof parsed.address !== "string") {
            throw new Error("Respuesta inválida al derivar dirección desde WebAssembly.");
        }
        return parsed.address;
    }

    async function wasmSignTransaction(params) {
        const wasm = await initRotsWasm();
        if (!wasm) throw new Error("Módulo WebAssembly no disponible");
        const jsonStr = JSON.stringify(params);
        const enc = new TextEncoder().encode(jsonStr);
        const ptr = wasm.rots_wasm_alloc(enc.length);
        if (!ptr) {
            enc.fill(0);
            throw new Error("Error de asignación en memoria WebAssembly");
        }
        let resPtr = 0;
        try {
            new Uint8Array(wasm.memory.buffer, ptr, enc.length).set(enc);
            enc.fill(0);
            resPtr = wasm.rots_c_sign_tx(ptr, enc.length);
        } finally {
            enc.fill(0);
            new Uint8Array(wasm.memory.buffer, ptr, enc.length).fill(0);
            wasm.rots_wasm_free(ptr, enc.length);
        }
        if (!resPtr) throw new Error("Error al recibir resultado desde WebAssembly");

        const view = new DataView(wasm.memory.buffer);
        const len = view.getUint32(resPtr, true);
        const bytes = new Uint8Array(wasm.memory.buffer, resPtr + 4, len);
        let resJson;
        try {
            resJson = new TextDecoder().decode(bytes);
        } finally {
            bytes.fill(0);
            wasm.rots_wasm_free(resPtr, len + 4);
        }

        const parsed = JSON.parse(resJson);
        if (parsed.error) throw new Error(parsed.error);
        return parsed;
    }

    async function deriveAesKey(password, saltBytes) {
        const enc = new TextEncoder();
        const pwBytes = enc.encode(password);
        let baseKey;
        try {
            baseKey = await crypto.subtle.importKey(
                "raw",
                pwBytes,
                "PBKDF2",
                false,
                ["deriveKey"]
            );
        } finally {
            pwBytes.fill(0);
        }
        return await crypto.subtle.deriveKey(
            {
                name: "PBKDF2",
                salt: saltBytes,
                iterations: 210000,
                hash: "SHA-512"
            },
            baseKey,
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
    }

    async function createNewWebWallet() {
        const p1 = document.getElementById("createPasswordInput").value;
        const p2 = document.getElementById("createPasswordConfirmInput").value;

        if (!p1 || p1.length < 12) {
            alert("La contraseña debe tener al menos 12 caracteres.");
            return;
        }
        if (p1 !== p2) {
            alert("Las contraseñas no coinciden.");
            return;
        }

        try {
            // 1. Generar par de claves post-cuánticas reales (ML-DSA-87) exclusivamente mediante WebAssembly.
            // Prohibido cualquier fallback JS inseguro: si WASM falla, abortamos explícitamente.
            const wInfo = await wasmGenerateWallet(0); // 0 = ML-DSA-87 / Dilithium5
            if (!wInfo || !wInfo.public_key || !wInfo.secret_key || wInfo.public_key === wInfo.secret_key) {
                throw new Error("Respuesta criptográfica inválida desde el motor WebAssembly.");
            }

            const addressHex = wInfo.address;
            const payloadBytes = new TextEncoder().encode(JSON.stringify({
                address: addressHex,
                secret_key: wInfo.secret_key,
                public_key: wInfo.public_key,
                scheme: wInfo.scheme
            }));

            // 2. Cifrar material criptográfico sensible con AES-GCM 256-bit (AUD6-B07: limpieza garantizada)
            const salt = crypto.getRandomValues(new Uint8Array(32));
            const iv = crypto.getRandomValues(new Uint8Array(12));

            let ciphertextBuf;
            try {
                const aesKey = await deriveAesKey(p1, salt);
                ciphertextBuf = await crypto.subtle.encrypt(
                    { name: "AES-GCM", iv: iv },
                    aesKey,
                    payloadBytes
                );
            } finally {
                payloadBytes.fill(0);
            }

            const keystoreObj = {
                version: 2,
                scheme: wInfo.scheme,
                address: addressHex,
                public_key: wInfo.public_key,
                salt: bufToHex(salt),
                iv: bufToHex(iv),
                ciphertext: bufToHex(ciphertextBuf),
                created_at: new Date().toISOString()
            };

            const keystoreStr = btoa(JSON.stringify(keystoreObj));

            document.getElementById("newWalletAddressDisplay").value = addressHex;
            document.getElementById("newWalletKeystoreDisplay").value = keystoreStr;
            document.getElementById("newWalletResultArea").style.display = "block";
            document.getElementById("createPasswordInput").value = "";
            document.getElementById("createPasswordConfirmInput").value = "";

            // Almacenar únicamente dirección y keystore cifrado en closure privado (jamás la contraseña)
            _walletVault.setPendingBackup(addressHex, keystoreStr);
        } catch (err) {
            alert("Error crítico al generar billetera post-cuántica WASM: " + err.message);
        }
    }

    function copyNewAddress() {
        const addr = document.getElementById("newWalletAddressDisplay").value;
        navigator.clipboard.writeText(addr).then(() => alert("Dirección copiada."));
    }

    function copyNewKeystore() {
        const ks = document.getElementById("newWalletKeystoreDisplay").value;
        navigator.clipboard.writeText(ks).then(() => alert("Clave encriptada copiada."));
    }

    function downloadWalletBackup() {
        const backup = _walletVault.getPendingBackup();
        if (!backup) return;
        const blob = new Blob([atob(backup.keystore)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `rots_wallet_${backup.address.substr(0, 12)}.json`;
        a.click();
        URL.revokeObjectURL(url);
    }

    function useNewWalletNow() {
        const backup = _walletVault.getPendingBackup();
        if (!backup) return;
        document.getElementById("unlockAddressInput").value = backup.address;
        document.getElementById("unlockKeystoreInput").value = backup.keystore;
        document.getElementById("unlockPasswordInput").value = "";
        const newKsEl = document.getElementById("newWalletKeystoreDisplay");
        if (newKsEl) newKsEl.value = "";
        const newAddrEl = document.getElementById("newWalletAddressDisplay");
        if (newAddrEl) newAddrEl.value = "";
        const newResultEl = document.getElementById("newWalletResultArea");
        if (newResultEl) newResultEl.style.display = "none";
        const activeAddrEl = document.getElementById("activeWalletAddress");
        if (activeAddrEl) activeAddrEl.innerText = "";
        _walletVault.clearPendingBackup();
        switchWalletTab('unlock');
        document.getElementById("unlockPasswordInput").focus();
    }

    async function unlockWallet() {
        const addr = document.getElementById("unlockAddressInput").value.trim();
        const pass = document.getElementById("unlockPasswordInput").value;
        const ksInput = document.getElementById("unlockKeystoreInput").value.trim();
        const feedback = document.getElementById("unlockFeedback");

        feedback.style.display = "none";

        if (!addr || !pass || !ksInput) {
            feedback.style.display = "block";
            feedback.style.color = "#ff6666";
            feedback.innerText = "Debes ingresar tu Dirección, tu Contraseña y la Clave Encriptada.";
            return;
        }

        try {
            let keystoreObj;
            try {
                const decoded = atob(ksInput);
                keystoreObj = JSON.parse(decoded);
            } catch (e) {
                keystoreObj = JSON.parse(ksInput);
            }

            const salt = hexToBuf(keystoreObj.salt);
            const iv = hexToBuf(keystoreObj.iv);
            const ciphertext = hexToBuf(keystoreObj.ciphertext);

            const aesKey = await deriveAesKey(pass, salt);
            const decryptedBuf = await crypto.subtle.decrypt(
                { name: "AES-GCM", iv: iv },
                aesKey,
                ciphertext
            );

            let skHex = "", pkHex = "", scheme = "ML-DSA-87", decAddr = null;
            try {
                const decStr = new TextDecoder().decode(decryptedBuf);
                const decObj = JSON.parse(decStr);
                if (keystoreObj.address && keystoreObj.address.toLowerCase() !== addr.toLowerCase()) {
                    throw new Error("La dirección ingresada no coincide con la dirección registrada en el keystore.");
                }
                if (!decObj.secret_key || !decObj.public_key || decObj.secret_key === decObj.public_key) {
                    throw new Error("Keystore inválido o corrupto: material de clave incompatible con PQC.");
                }
                if (decObj.address && String(decObj.address).toLowerCase() !== addr.toLowerCase()) {
                    throw new Error("La dirección ingresada no coincide con la dirección autenticada del keystore.");
                }
                decAddr = decObj.address ? String(decObj.address) : null;
                skHex = decObj.secret_key;
                pkHex = decObj.public_key;
                scheme = decObj.scheme || "ML-DSA-87";
            } finally {
                new Uint8Array(decryptedBuf).fill(0);
            }

            // AUD10-A07: Derivar siempre la dirección canónica desde la clave pública autenticada por AES-GCM
            const derivedAddr = await wasmGetAddress(pkHex);
            if (derivedAddr.toLowerCase() !== addr.toLowerCase() || (decAddr && derivedAddr.toLowerCase() !== decAddr.toLowerCase())) {
                throw new Error("La dirección ingresada no coincide con la dirección derivada criptográficamente de public_key.");
            }

            _walletVault.setActive({
                address: addr,
                publicKeyHex: pkHex,
                secretKeyHex: skHex,
                scheme: scheme
            });
            document.getElementById("unlockPasswordInput").value = "";

            // AUD12-B08: Guardar solo dirección y keystore cifrado en sessionStorage (se limpia al cerrar la pestaña)
            sessionStorage.setItem("rots_saved_address", addr);
            sessionStorage.setItem("rots_saved_keystore", ksInput);

            // Actualizar interfaz
            document.getElementById("walletUnlockBox").style.display = "none";
            document.getElementById("walletCreateBox").style.display = "none";
            document.getElementById("walletActiveCard").style.display = "block";
            document.getElementById("activeWalletAddress").innerText = addr;

            refreshActiveWalletBalance();
        } catch (err) {
            feedback.style.display = "block";
            feedback.style.color = "#ff6666";
            feedback.innerText = "Error de autenticación: Contraseña incorrecta o clave encriptada inválida (" + err.message + ")";
        }
    }

    function lockWallet() {
        _walletVault.clearAll();
        // AUD9-M05 / AUD12-B08: Eliminar keystore cifrado y dirección de sessionStorage, localStorage (sesiones previas) y DOM al bloquear/cerrar sesión.
        try {
            sessionStorage.removeItem("rots_saved_keystore");
            sessionStorage.removeItem("rots_saved_address");
            localStorage.removeItem("rots_saved_keystore");
            localStorage.removeItem("rots_saved_address");
        } catch (_) {}
        const ksEl = document.getElementById("unlockKeystoreInput");
        if (ksEl) ksEl.value = "";
        const addrEl = document.getElementById("unlockAddressInput");
        if (addrEl) addrEl.value = "";
        const newKsEl = document.getElementById("newWalletKeystoreDisplay");
        if (newKsEl) newKsEl.value = "";
        const newAddrEl = document.getElementById("newWalletAddressDisplay");
        if (newAddrEl) newAddrEl.value = "";
        const newResultEl = document.getElementById("newWalletResultArea");
        if (newResultEl) newResultEl.style.display = "none";
        const activeAddrEl = document.getElementById("activeWalletAddress");
        if (activeAddrEl) activeAddrEl.innerText = "";
        document.getElementById("walletActiveCard").style.display = "none";
        document.getElementById("walletUnlockBox").style.display = "block";
        document.getElementById("unlockPasswordInput").value = "";
    }

    function copyActiveAddress() {
        const addr = _walletVault.getAddress();
        if (!addr) return;
        navigator.clipboard.writeText(addr).then(() => alert("Dirección copiada al portapapeles."));
    }

    async function refreshActiveWalletBalance() {
        const addr = _walletVault.getAddress();
        if (!addr) return;
        const balElem = document.getElementById("activeWalletBalance");
        balElem.innerText = "Consultando...";

        try {
            const res = await rpcQuery("rots_getBalance", [addr]);
            if (res !== null) {
                const parsed = typeof res === "string" ? JSON.parse(res) : res;
                balElem.innerText = `${parsed.formatted || parsed.atomic || 0} ROTS`;
            } else {
                balElem.innerText = "0.00 ROTS (Sin transacciones confirmadas)";
            }
        } catch (e) {
            balElem.innerText = "0.00 ROTS";
        }
    }

    async function sendDirectWebTransaction() {
        const dest = document.getElementById("destAddressInput").value.trim();
        const amt = document.getElementById("transferAmountInput").value.trim();
        const feedback = document.getElementById("txSendingFeedback");

        feedback.style.display = "none";

        if (!dest || !amt) {
            feedback.style.display = "block";
            feedback.style.color = "#ff6666";
            feedback.innerText = "Por favor ingresa la dirección de destino y el monto a transferir.";
            return;
        }

        const amtAllianz = parseRotsToAllianzBigInt(amt);
        const numAmt = Number(amt);
        if (amtAllianz === null || isNaN(numAmt) || numAmt <= 0) {
            feedback.style.display = "block";
            feedback.style.color = "#ff6666";
            feedback.innerText = "El monto debe ser un número decimal positivo con hasta 18 decimales.";
            return;
        }

        feedback.style.display = "block";
        feedback.style.color = "var(--gold-accent)";
        feedback.innerText = "Consultando UTXOs disponibles y firmando con criptografía post-cuántica ML-DSA-87...";

        const fromAddress = _walletVault.getAddress() || "Web Wallet";

        // 1. Consultar UTXOs disponibles preservando precisión exacta u128 (AUD9-M16 y AUD9-B13).
        // Primero intenta el nodo RPC local; si no responde, consulta el Gateway `/api/utxos?address=...`.
        let utxos = [];
        let shardId = 0;
        try {
            let uRes = await fetch(RPC_URL, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    method: "rots_getUtxos",
                    params: [fromAddress],
                    id: 1
                })
            }).catch(() => null);

            if (!uRes || !uRes.ok) {
                uRes = await fetch(`/api/utxos?address=${encodeURIComponent(fromAddress)}`, {
                    method: "GET",
                    headers: { "Accept": "application/json" }
                }).catch(() => null);
            }

            if (uRes && uRes.ok) {
                const rawText = await uRes.text();
                const uData = JSON.parse(rawText);
                const list = Array.isArray(uData.result) ? uData.result : (Array.isArray(uData.utxos) ? uData.utxos : []);
                if (uData && Number.isInteger(uData.shard_id) && uData.shard_id >= 0) {
                    shardId = uData.shard_id;
                } else if (list.length > 0 && list[0] && Number.isInteger(list[0].shard_id) && list[0].shard_id >= 0) {
                    shardId = list[0].shard_id;
                }
                const seenOutpoints = new Set();
                utxos = list.map(u => {
                    const txId = u.tx_id || (Array.isArray(u) && u[0] && u[0].tx_id ? u[0].tx_id : "");
                    const idx = u.index !== undefined ? u.index : (Array.isArray(u) && u[0] && u[0].index !== undefined ? u[0].index : 0);
                    // AUD9-B13: Exigir cadena decimal exacta (`amount_str` o `amount_allianz`) para nunca truncar u128 vía IEEE-754.
                    let exactAmt = null;
                    if (typeof u.amount_str === "string" && /^\d+$/.test(u.amount_str)) {
                        exactAmt = u.amount_str;
                    } else if (typeof u.amount_allianz === "string" && /^\d+$/.test(u.amount_allianz)) {
                        exactAmt = u.amount_allianz;
                    } else if (typeof u.amount === "string" && /^\d+$/.test(u.amount)) {
                        exactAmt = u.amount;
                    } else if (typeof u.amount === "number" && Number.isSafeInteger(u.amount) && u.amount >= 0) {
                        exactAmt = String(u.amount);
                    }
                    const uShard = Number.isInteger(u.shard_id) && u.shard_id >= 0 ? u.shard_id : shardId;
                    return {
                        tx_id: txId,
                        index: idx,
                        amount_allianz: exactAmt,
                        shard_id: uShard
                    };
                }).filter(u => {
                    if (!u.tx_id || !u.amount_allianz || u.amount_allianz === "0") return false;
                    const key = `${u.tx_id}:${u.index}`;
                    if (seenOutpoints.has(key)) return false;
                    seenOutpoints.add(key);
                    return true;
                });
                if (utxos.length > 0 && Number.isInteger(utxos[0].shard_id) && utxos[0].shard_id >= 0) {
                    shardId = utxos[0].shard_id;
                }
            }
        } catch (_) {}

        const feeAllianz = "1000000000000000"; // 0.001 ROTS

        let rawTxHex = null;
        let realTxId = null;

        // Firmar transacción canónica con firmas PQC (WASM) usando la bóveda encapsulada
        if (_walletVault.isUnlocked() && utxos.length > 0) {
            try {
                feedback.innerText = "Construyendo transacción binaria y firmando con ML-DSA-87 (WebAssembly)...";
                const signRes = await _walletVault.signTx({
                    recipient: dest,
                    amount_allianz: amtAllianz.toString(),
                    fee_allianz: feeAllianz,
                    utxos: utxos,
                    shard_id: shardId
                });
                rawTxHex = signRes.raw_hex;
                realTxId = signRes.tx_id;
            } catch (err) {
                console.warn("[ROTS WASM Sign Error]", err);
            }
        }

        // VULN-21: Abortar si la firma criptográfica o la transacción binaria no fueron generadas.
        if (!rawTxHex || !realTxId) {
            feedback.style.color = "#ff6666";
            feedback.innerText = "Error: No fue posible generar la firma criptográfica post-cuántica ni la transacción binaria. Verifica que tu billetera esté desbloqueada y cuente con UTXOs suficientes.";
            return;
        }

        const txHash = realTxId;

        const txPayload = {
            tx_hash: txHash,
            raw_tx: rawTxHex
        };

        // 1. Intentar enviar primero al nodo local RPC con raw_tx hex legítimo
        let localSuccess = false;
        if (rawTxHex) {
            try {
                const rpcRes = await fetch(RPC_URL, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        jsonrpc: "2.0",
                        method: "rots_sendRawTransaction",
                        params: [rawTxHex],
                        id: 1
                    })
                }).catch(() => null);

                if (rpcRes && rpcRes.ok) {
                    const rpcData = await rpcRes.json();
                    if (!rpcData.error) {
                        localSuccess = true;
                    }
                }
            } catch (_) {}
        }

        // 2. Transmitir al Gateway de Cloudflare (/api/tx) únicamente si el nodo local no respondió
        let gatewaySuccess = false;
        if (!localSuccess) {
            try {
                const gwRes = await fetch("/api/tx", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(txPayload)
                }).catch(() => null);

                if (gwRes && gwRes.ok) {
                    gatewaySuccess = true;
                }
            } catch (_) {}
        }

        if (localSuccess || gatewaySuccess) {
            feedback.style.color = "#00ff88";
            feedback.innerHTML = `
                <div class="rots-u-114">¡Transacción Difundida a la Red con Éxito!</div>
                <div class="rots-u-115">Hash de Transacción:</div>
                <div class="rots-u-116">${escapeHtml(txHash)}</div>
                <div class="rots-u-117">
                    Canal: ${localSuccess ? `Nodo Validador Local (${escapeHtml(RPC_URL)})` : "Gateway Global Cloudflare Pages"}
                </div>
            `;
            document.getElementById("transferAmountInput").value = "";
            document.getElementById("destAddressInput").value = "";
            setTimeout(refreshActiveWalletBalance, 5000);
        } else {
            feedback.style.color = "#ff6666";
            feedback.innerText = "No fue posible conectar con el nodo local ni con el gateway de red. Verifica tu conexión.";
        }
    }

    // Auto-completar datos guardados si existen en la sesión actual al cargar la página
    window.addEventListener("DOMContentLoaded", () => {
        const savedAddr = sessionStorage.getItem("rots_saved_address");
        const savedKs = sessionStorage.getItem("rots_saved_keystore");
        if (savedAddr && savedKs) {
            const inputAddr = document.getElementById("unlockAddressInput");
            const inputKs = document.getElementById("unlockKeystoreInput");
            if (inputAddr && inputKs) {
                inputAddr.value = savedAddr;
                inputKs.value = savedKs;
            }
        }
    });

    function activateView(viewName, el) {
        document.querySelectorAll(".nav-item").forEach(b => b.classList.remove("active"));
        document.querySelectorAll(".content-panel").forEach(p => p.classList.remove("active"));

        el.classList.add("active");
        document.getElementById(`view-${viewName}`).classList.add("active");
        if (viewName === "committee") {
            loadRegisteredPeers();
        }
        if (viewName === "monetary") {
            setTimeout(renderMonetaryCurve, 60);
        }
    }

    async function loadRegisteredPeers() {
        try {
            let res = await fetch("/api/peers").catch(() => null);
            if (!res || !res.ok) {
                res = await fetch("peers.json");
            }
            if (res && res.ok) {
                const data = await res.json();
                const tbody = document.getElementById("registeredPeersTableBody");
                const countSpan = document.getElementById("totalPeersCount");
                if (!tbody) return;
                tbody.innerHTML = "";
                
                const list = data.validators || (data.peers ? data.peers.map(p => ({ onion: p, validator_key: "", weight: 1 })) : []);
                if (countSpan) countSpan.innerText = list.length;

                list.forEach((v, idx) => {
                    const tr = document.createElement("tr");
                    const ep = String(v.onion || v.address || v.peer || "");
                    const key = String(v.validator_key || "No especificada");
                    const shortKey = key.length > 20 ? key.substring(0, 10) + "..." + key.substring(key.length - 8) : key;
                    tr.innerHTML = `
                        <td class="rots-u-118">${escapeHtml(ep)}</td>
                        <td class="rots-u-119" title="${escapeHtml(key)}">${escapeHtml(shortKey)}</td>
                        <td class="rots-u-120">${escapeHtml(v.weight ?? 1)}</td>
                        <td><span class="chip-tag active">Disponible</span></td>
                    `;
                    tbody.appendChild(tr);
                });
            }
        } catch (err) {
            console.warn("No se pudo cargar la lista de peers:", err);
        }
    }

    async function registerValidatorNode() {
        const onion = document.getElementById("regOnionInput").value.trim();
        const validator_key = document.getElementById("regKeyInput").value.trim();
        const authTokenEl = document.getElementById("reg-auth-token");
        const authToken = authTokenEl ? authTokenEl.value.trim() : "";
        const fb = document.getElementById("regFeedback");

        if (!onion) {
            alert("Por favor ingresa tu dirección .onion o IP del nodo.");
            return;
        }
        if (validator_key && !/^[0-9a-fA-F]{3586,8772}$/.test(validator_key)) {
            fb.style.display = "block";
            fb.style.color = "var(--danger-color)";
            fb.innerText = "Error: validator_key debe estar vacío o contener la clave pública PQC completa (3586–8772 caracteres hex).";
            return;
        }
        if (validator_key && !authToken) {
            fb.style.display = "block";
            fb.style.color = "var(--danger-color)";
            fb.innerText = "Aviso: para incluir una Clave Pública PQC debes proporcionar el Token de Registro Autorizado.";
            return;
        }

        fb.style.display = "block";
        fb.style.color = "var(--gold-accent)";
        fb.innerText = "Registrando nodo validador en el directorio de Cloudflare...";

        try {
            const headers = { "Content-Type": "application/json" };
            if (authToken) {
                headers["Authorization"] = "Bearer " + authToken;
            }
            const res = await fetch("/api/peers", {
                method: "POST",
                headers: headers,
                body: JSON.stringify({ onion, validator_key })
            });

            if (res.ok) {
                const data = await res.json();
                const isVerified = Boolean(data && (data.authenticated === true || (data.entry && data.entry.authenticated === true)));
                fb.style.color = isVerified ? "var(--success-color)" : "var(--gold-accent)";
                fb.innerText = isVerified
                    ? "Validador autenticado y registrado con éxito en el directorio."
                    : "Nodo público registrado temporalmente (no verificado, TTL 2h). Proporciona el Token de Registro para verificación persistente.";
                document.getElementById("regOnionInput").value = "";
                document.getElementById("regKeyInput").value = "";
                if (authTokenEl) authTokenEl.value = "";
                setTimeout(loadRegisteredPeers, 1000);
            } else {
                const err = await res.json();
                fb.style.color = "var(--danger-color)";
                fb.innerText = "Error al registrar nodo: " + (err.error || "Fallo en el servicio");
            }
        } catch (e) {
            fb.style.color = "var(--danger-color)";
            fb.innerText = "Nota: Para registrar dinámicamente en vivo, asegúrate de tener Cloudflare Workers/KV activo o actualiza peers.json.";
        }
    }

    function copyDiscoveryDirective() {
        const url = window.location.origin + "/api/peers";
        const directive = `# URL de descubrimiento automático en Cloudflare\ndiscovery_url = ${url}\ndiscovery_interval_secs = 300\n`;
        navigator.clipboard.writeText(directive).then(() => {
            alert("Directiva copiada al portapapeles:\n\n" + directive + "\nPégala en tu archivo rots.conf");
        });
    }

    // ==============================================================================
    // RENDERIZADOR DE LA CURVA MONETARIA CANÓNICA Y POSICIÓN ACTUAL
    // ==============================================================================
    let latestKnownHeight = 1;

    function renderMonetaryCurve() {
        const canvas = document.getElementById("monetaryCurveCanvas");
        if (!canvas) return;

        const dpr = window.devicePixelRatio || 1;
        const rect = canvas.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) return;

        canvas.width = rect.width * dpr;
        canvas.height = rect.height * dpr;

        const ctx = canvas.getContext("2d");
        ctx.scale(dpr, dpr);

        const width = rect.width;
        const height = rect.height;

        const padLeft = 65;
        const padRight = 35;
        const padTop = 25;
        const padBottom = 35;

        const chartW = width - padLeft - padRight;
        const chartH = height - padTop - padBottom;

        ctx.clearRect(0, 0, width, height);

        const TOTAL_BLOCKS = 187920000;
        const TOTAL_DAYS = 8700;
        const MAX_SUPPLY = 100000000;

        // Función matemática S(r) normalizada en r ∈ [0, 1]
        // S(r) = sqrt(1 - (1 - r)^2)
        function S_norm(r) {
            if (r <= 0) return 0;
            if (r >= 1) return 1;
            return Math.sqrt(1 - Math.pow(1 - r, 2));
        }

        // 1. Dibujar Cuadrícula y Ejes
        ctx.strokeStyle = "rgba(255, 255, 255, 0.05)";
        ctx.lineWidth = 1;
        ctx.font = "10px 'JetBrains Mono', monospace";
        ctx.fillStyle = "#666666";
        ctx.textAlign = "right";
        ctx.textBaseline = "middle";

        // Eje Y: Suministro (0, 25M, 50M, 75M, 100M ROTS)
        const yTicks = [0, 25000000, 50000000, 75000000, 100000000];
        yTicks.forEach(val => {
            const y = padTop + chartH - (val / MAX_SUPPLY) * chartH;
            ctx.beginPath();
            ctx.moveTo(padLeft, y);
            ctx.lineTo(padLeft + chartW, y);
            ctx.stroke();
            const label = val === 0 ? "0" : (val / 1000000) + "M";
            ctx.fillText(label, padLeft - 10, y);
        });

        // Eje X: Años (2026, 2030, 2035, 2040, 2045, 2050)
        const years = [
            { year: 2026, r: 0 },
            { year: 2030, r: (4 * 365) / TOTAL_DAYS },
            { year: 2035, r: (9 * 365) / TOTAL_DAYS },
            { year: 2040, r: (14 * 365) / TOTAL_DAYS },
            { year: 2045, r: (19 * 365) / TOTAL_DAYS },
            { year: 2050, r: 1.0 }
        ];

        ctx.textAlign = "center";
        ctx.textBaseline = "top";
        years.forEach(item => {
            const x = padLeft + item.r * chartW;
            ctx.beginPath();
            ctx.moveTo(x, padTop);
            ctx.lineTo(x, padTop + chartH);
            ctx.stroke();
            ctx.fillText(String(item.year), x, padTop + chartH + 10);
        });

        // 2. Trazar la Curva Teórica con Gradiente Dorado
        const grad = ctx.createLinearGradient(0, padTop, 0, padTop + chartH);
        grad.addColorStop(0, "rgba(216, 185, 119, 0.35)");
        grad.addColorStop(1, "rgba(216, 185, 119, 0.0)");

        ctx.beginPath();
        const steps = 200;
        for (let i = 0; i <= steps; i++) {
            const r = i / steps;
            const x = padLeft + r * chartW;
            const y = padTop + chartH - S_norm(r) * chartH;
            if (i === 0) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
        }

        // Rellenar área bajo la curva
        ctx.save();
        ctx.lineTo(padLeft + chartW, padTop + chartH);
        ctx.lineTo(padLeft, padTop + chartH);
        ctx.closePath();
        ctx.fillStyle = grad;
        ctx.fill();
        ctx.restore();

        // Trazar línea de la curva
        ctx.beginPath();
        for (let i = 0; i <= steps; i++) {
            const r = i / steps;
            const x = padLeft + r * chartW;
            const y = padTop + chartH - S_norm(r) * chartH;
            if (i === 0) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
        }
        ctx.strokeStyle = "#d8b977";
        ctx.lineWidth = 2.5;
        ctx.shadowColor = "rgba(216, 185, 119, 0.6)";
        ctx.shadowBlur = 10;
        ctx.stroke();
        ctx.shadowBlur = 0;

        // 3. Hito del Punto Medio (t = T/2, mes 145 -> 86.602.540 ROTS)
        const midR = 0.5;
        const midX = padLeft + midR * chartW;
        const midY = padTop + chartH - S_norm(midR) * chartH;
        ctx.strokeStyle = "rgba(216, 185, 119, 0.35)";
        ctx.setLineDash([3, 4]);
        ctx.beginPath();
        ctx.moveTo(midX, padTop + chartH);
        ctx.lineTo(midX, midY);
        ctx.stroke();
        ctx.setLineDash([]);

        ctx.fillStyle = "#d8b977";
        ctx.beginPath();
        ctx.arc(midX, midY, 3, 0, Math.PI * 2);
        ctx.fill();

        ctx.font = "9.5px 'JetBrains Mono', monospace";
        ctx.fillStyle = "rgba(216, 185, 119, 0.85)";
        ctx.textAlign = "center";
        ctx.fillText("Hito 86.6% (2038)", midX, midY - 14);

        // 4. Marcador Dinámico de la Posición Actual ("Por Dónde Vamos")
        const currentH = Number(latestKnownHeight) || 1;
        const nowR = Math.min(1.0, Math.max(0.0, currentH / TOTAL_BLOCKS));
        const nowX = padLeft + nowR * chartW;
        const nowY = padTop + chartH - S_norm(nowR) * chartH;

        // Línea vertical punteada en cian hacia el punto actual
        ctx.strokeStyle = "rgba(0, 229, 255, 0.6)";
        ctx.setLineDash([3, 3]);
        ctx.beginPath();
        ctx.moveTo(nowX, padTop + chartH);
        ctx.lineTo(nowX, nowY);
        ctx.stroke();
        ctx.setLineDash([]);

        // Halo pulsante exterior
        ctx.fillStyle = "rgba(0, 229, 255, 0.25)";
        ctx.beginPath();
        ctx.arc(nowX, nowY, 9, 0, Math.PI * 2);
        ctx.fill();

        // Punto central brillante
        ctx.fillStyle = "#00e5ff";
        ctx.shadowColor = "#00e5ff";
        ctx.shadowBlur = 12;
        ctx.beginPath();
        ctx.arc(nowX, nowY, 4.5, 0, Math.PI * 2);
        ctx.fill();
        ctx.shadowBlur = 0;

        // Etiqueta flotante del punto actual
        ctx.font = "bold 10px 'JetBrains Mono', monospace";
        ctx.fillStyle = "#00e5ff";
        ctx.textAlign = nowR > 0.8 ? "right" : "left";
        const tagX = nowR > 0.8 ? nowX - 12 : nowX + 12;
        ctx.fillText(`● ESTÁS AQUÍ (#${currentH})`, tagX, nowY - 2);

        // 5. Actualizar tarjetas informativas inferiores
        const curSupplyNum = MAX_SUPPLY * S_norm(nowR);
        const curPct = (nowR <= 0 ? 0.0001 : (curSupplyNum / MAX_SUPPLY) * 100);
        const elPct = document.getElementById("curveProgressPct");
        const elRatio = document.getElementById("curveProgressRatio");
        const elReward = document.getElementById("curveCurrentReward");
        const elTime = document.getElementById("curveCurrentTime");
        const elYear = document.getElementById("curveCurrentYear");

        if (elPct) elPct.innerText = `${curPct.toFixed(4)}%`;
        if (elRatio) elRatio.innerText = `${curSupplyNum.toLocaleString("en-US", { maximumFractionDigits: 0 })} / 100.000.000 ROTS`;

        // Cálculo de recompensa instantánea en el punto actual (derivada numérica)
        const deltaBlocks = 21600; // 1 día de bloques (cadencia 4.0s)
        const rNext = Math.min(1.0, (currentH + deltaBlocks) / TOTAL_BLOCKS);
        const dayEmission = (S_norm(rNext) - S_norm(nowR)) * MAX_SUPPLY;
        const blockReward = Math.max(0, dayEmission / deltaBlocks);
        if (elReward) elReward.innerText = `~${blockReward.toFixed(3)} ROTS`;

        const curDay = Math.min(TOTAL_DAYS, Math.floor(currentH / 21600) + 1);
        if (elTime) elTime.innerText = `Día ${curDay.toLocaleString("en-US")} de 8.700`;
        const estYear = (2026 + (curDay / 365)).toFixed(1);
        if (elYear) elYear.innerText = `Año ${estYear} (Bloque #${currentH})`;
    }

    function setupCurveTooltip() {
        const canvas = document.getElementById("monetaryCurveCanvas");
        const tooltip = document.getElementById("curveTooltip");
        if (!canvas || !tooltip) return;

        canvas.addEventListener("mousemove", (e) => {
            const rect = canvas.getBoundingClientRect();
            const mouseX = e.clientX - rect.left;
            const padLeft = 65;
            const padRight = 35;
            const chartW = rect.width - padLeft - padRight;

            if (mouseX < padLeft || mouseX > padLeft + chartW) {
                tooltip.style.display = "none";
                return;
            }

            const r = (mouseX - padLeft) / chartW;
            const blockH = Math.round(r * 187920000);
            const supply = 100000000 * Math.sqrt(1 - Math.pow(1 - r, 2));
            const year = (2026 + (r * 24.2)).toFixed(1);
            const pct = (supply / 1000000).toFixed(2);

            tooltip.style.display = "block";
            tooltip.style.left = `${Math.min(rect.width - 200, Math.max(10, mouseX + 15))}px`;
            tooltip.style.top = `${Math.max(10, e.clientY - rect.top - 50)}px`;
            tooltip.innerHTML = `
                <div class="rots-u-121">Año ~${year} · Bloque #${blockH.toLocaleString("en-US")}</div>
                <div class="rots-u-122">Suministro: ${supply.toLocaleString("en-US", { maximumFractionDigits: 0 })} ROTS (${pct}%)</div>
            `;
        });

        canvas.addEventListener("mouseleave", () => {
            tooltip.style.display = "none";
        });

        window.addEventListener("resize", () => {
            renderMonetaryCurve();
        });
    }

    const I18N = {
        es: {
            m_cadence: "Cadencia de Bloque",
            m_cadence_sub: "Red Tor v3 & P2P Cifrado ML-KEM",
            m_mempool: "Mempool Cifrada",
            m_mempool_sub: "Protección Anti-MEV Shamir Fp",
            nav_explorer: "Explorador de Cadena",
            nav_committee: "Comité BFT & Seguridad",
            nav_balance: "Consultar Saldo",
            nav_wallet: "Billetera Web & Transferencia",
            nav_monetary: "Política Monetaria",
            nav_paper: "Whitepaper & Specs",
            p_explorer_title: "Registro Canónico de Bloques",
            p_explorer_desc: "Consenso HotStuff BFT de dos cadenas · Cadencia 4s",
            p_paper_title: "Whitepaper Técnico & Especificaciones",
            btn_open_paper: "Abrir Paper Completo (PDF / Impresión) ↗",
            spec_1_t: "1. Cero Curvas Elípticas",
            spec_1_d: "100% libre de ECDSA, Ed25519, BLS y Ristretto255. Seguridad basada exclusivamente en retículos NIST Nivel 5 (ML-DSA-87, Falcon-1024, ML-KEM-1024) y hashes BLAKE3-512.",
            spec_2_t: "2. Privacidad STARK / FRI",
            spec_2_d: "Pruebas de rango de 128 bits (hasta 100M ROTS con 18 decimales) y conservación de balance sobre Goldilocks (p = 2^64 - 2^32 + 1) con verificación AIR completa Q(x)=C(x)/Z_H(x) y Merkle BLAKE3-512.",
            spec_3_t: "3. Consenso BFT & Anti-MEV",
            spec_3_d: "2-Chain HotStuff BFT (4s/bloque), View-Change con TimeoutCertificate, agregación STARK para comités grandes y mempool cifrada con Shamir Fp + ML-KEM-1024.",
            dl_title: "Descargar Nodo P2P Soberano (Sin Servidor Central)",
            dl_desc: "La red ROTS opera por P2P puro (PEX + Tor .onion + peers.db) sin depender de servidores centrales. Descarga el binario compilado en Rust para Windows x64 y la configuración inicial.",
            dl_btn_win: "Descargar rots-node.exe (Win64) ↓",
            cli_title: "Guía Rápida de Nodo & Billetera Soberana (CLI)",
            th_comp: "Subsistema",
            th_algo: "Primitiva Implementada",
            th_sec: "Seguridad Cuántica"
        },
        en: {
            m_cadence: "Block Cadence",
            m_cadence_sub: "Tor v3 & ML-KEM Encrypted P2P",
            m_mempool: "Encrypted Mempool",
            m_mempool_sub: "Shamir Fp Anti-MEV Protection",
            nav_explorer: "Chain Explorer",
            nav_committee: "BFT Committee & Security",
            nav_balance: "Balance Audit",
            nav_wallet: "Web Wallet & Transfer",
            nav_monetary: "Monetary Policy",
            nav_paper: "Whitepaper & Specs",
            p_explorer_title: "Canonical Block Ledger",
            p_explorer_desc: "2-Chain HotStuff BFT Consensus · 4s Cadence",
            p_paper_title: "Technical Whitepaper & Specifications",
            btn_open_paper: "Open Full Paper (PDF / Print) ↗",
            spec_1_t: "1. Zero Elliptic Curves",
            spec_1_d: "100% free of ECDSA, Ed25519, BLS, and Ristretto255. Security relies strictly on NIST Level-5 lattices (ML-DSA-87, Falcon-1024, ML-KEM-1024) and BLAKE3-512.",
            spec_2_t: "2. STARK / FRI Privacy",
            spec_2_d: "128-bit range proofs (up to 100M ROTS with 18 decimals) and balance conservation over Goldilocks (p = 2^64 - 2^32 + 1) with full AIR quotient Q(x)=C(x)/Z_H(x) and BLAKE3-512 Merkle verification.",
            spec_3_t: "3. BFT Consensus & Anti-MEV",
            spec_3_d: "2-Chain HotStuff BFT (4s/block), TimeoutCertificate view-change, STARK quorum aggregation for large committees, and Shamir Fp + ML-KEM-1024 encrypted mempool.",
            dl_title: "Download Sovereign P2P Node (Serverless)",
            dl_desc: "The ROTS network runs pure P2P (PEX + Tor .onion + peers.db) with zero central-server dependency. Download the compiled Rust Win64 binary and initial config.",
            dl_btn_win: "Download rots-node.exe (Win64) ↓",
            cli_title: "Node & Sovereign Wallet Quickstart (CLI)",
            th_comp: "Subsystem",
            th_algo: "Implemented Primitive",
            th_sec: "Quantum Security"
        }
    };

    function applyLanguage(lang) {
        const dict = I18N[lang] || I18N.es;
        document.documentElement.lang = lang;
        document.querySelectorAll("[data-i18n]").forEach((el) => {
            const key = el.getAttribute("data-i18n");
            if (dict[key]) el.textContent = dict[key];
        });
        const btnEs = document.getElementById("btnLangEs");
        const btnEn = document.getElementById("btnLangEn");
        if (btnEs && btnEn) {
            btnEs.style.background = lang === "es" ? "var(--gold-subtle)" : "transparent";
            btnEs.style.color = lang === "es" ? "var(--gold-accent)" : "var(--text-secondary)";
            btnEn.style.background = lang === "en" ? "var(--gold-subtle)" : "transparent";
            btnEn.style.color = lang === "en" ? "var(--gold-accent)" : "var(--text-secondary)";
        }
        localStorage.setItem("rots_lang", lang);
    }

    const savedLang = localStorage.getItem("rots_lang");
    if (savedLang === "en" || savedLang === "es") applyLanguage(savedLang);

    populateCommitteeGrid();
    loadRegisteredPeers();
    setupCurveTooltip();
    setInterval(fetchNetworkState, 2000);
    fetchNetworkState();
    setTimeout(renderMonetaryCurve, 200);
// M-08: Despachador de eventos sin inline handlers (CSP strict script-src 'self' 'wasm-unsafe-eval')
document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("img.brand-logo").forEach((img) => {
        img.addEventListener("error", () => { img.style.display = "none"; });
    });
    const rpcInput = document.getElementById("rpcEndpointInput");
    if (rpcInput) {
        rpcInput.addEventListener("change", (e) => updateRpcUrl(e.target.value));
    }
    const searchInput = document.getElementById("universalSearchInput");
    if (searchInput) {
        searchInput.addEventListener("keydown", (e) => {
            if (e.key === "Enter") handleUniversalSearch();
        });
    }
    const blockModal = document.getElementById("blockModal");
    if (blockModal) {
        blockModal.addEventListener("click", (e) => {
            if (e.target === blockModal) closeBlockModal();
        });
    }
    document.addEventListener("click", (e) => {
        const el = e.target.closest("[data-action]");
        if (!el) return;
        const action = el.getAttribute("data-action");
        const arg = el.getAttribute("data-arg");
        switch (action) {
            case "applyLanguage": if (typeof applyLanguage === "function") applyLanguage(arg); break;
            case "openMonetaryNav": { const nav = document.querySelectorAll(".nav-item")[4]; if (nav) nav.click(); break; }
            case "activateView": activateView(arg, el); break;
            case "handleUniversalSearch": handleUniversalSearch(); break;
            case "registerValidatorNode": registerValidatorNode(); break;
            case "copyDiscoveryDirective": copyDiscoveryDirective(); break;
            case "queryBalance": queryBalance(); break;
            case "switchWalletTab": switchWalletTab(arg); break;
            case "lockWallet": lockWallet(); break;
            case "copyActiveAddress": copyActiveAddress(); break;
            case "refreshActiveWalletBalance": refreshActiveWalletBalance(); break;
            case "unlockWallet": unlockWallet(); break;
            case "createNewWebWallet": createNewWebWallet(); break;
            case "copyNewAddress": copyNewAddress(); break;
            case "copyNewKeystore": copyNewKeystore(); break;
            case "downloadWalletBackup": downloadWalletBackup(); break;
            case "useNewWalletNow": useNewWalletNow(); break;
            case "sendDirectWebTransaction": sendDirectWebTransaction(); break;
            case "closeBlockModal": closeBlockModal(); break;
        }
    });
});