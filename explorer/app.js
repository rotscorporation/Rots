/**
 * Rots Web Block Explorer - Cliente Frontend SPA
 * Conexión nativa JSON-RPC 2.0 con nodos Rots BFT Post-Cuánticos
 */

(function () {
    let rpcUrl = "http://127.0.0.1:8545";
    let isConnected = false;
    let pollInterval = null;

    // Elementos DOM
    const rpcEndpointInput = document.getElementById("rpcEndpoint");
    const btnConnect = document.getElementById("btnConnect");
    const rpcStatusDot = document.getElementById("rpcStatusDot");
    const rpcStatusText = document.getElementById("rpcStatusText");

    const valBlockHeight = document.getElementById("valBlockHeight");
    const valChainId = document.getElementById("valChainId");
    const valStaked = document.getElementById("valStaked");
    const valValidators = document.getElementById("valValidators");
    const valMempool = document.getElementById("valMempool");

    const blocksTableBody = document.getElementById("blocksTableBody");
    const btnRefresh = document.getElementById("btnRefresh");

    const searchInput = document.getElementById("searchInput");
    const btnSearch = document.getElementById("btnSearch");
    const searchResultArea = document.getElementById("searchResultArea");
    const resultContent = document.getElementById("resultContent");
    const btnCloseResult = document.getElementById("btnCloseResult");

    const walletQueryInput = document.getElementById("walletQueryInput");
    const btnQueryWallet = document.getElementById("btnQueryWallet");
    const walletQueryResult = document.getElementById("walletQueryResult");
    const walletBalanceDisplay = document.getElementById("walletBalanceDisplay");
    const walletUtxoCountDisplay = document.getElementById("walletUtxoCountDisplay");

    const rawTxInput = document.getElementById("rawTxInput");
    const btnBroadcastTx = document.getElementById("btnBroadcastTx");
    const broadcastResult = document.getElementById("broadcastResult");

    const blockModal = document.getElementById("blockModal");
    const modalBlockTitle = document.getElementById("modalBlockTitle");
    const modalBlockBody = document.getElementById("modalBlockBody");
    const btnModalClose = document.getElementById("btnModalClose");

    // Ejecutor genérico de llamadas JSON-RPC 2.0
    async function rpcCall(method, params = []) {
        const payload = {
            jsonrpc: "2.0",
            method: method,
            params: params,
            id: Date.now()
        };

        try {
            const resp = await fetch(rpcUrl, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload)
            });

            if (!resp.ok) {
                throw new Error(`HTTP error ${resp.status}`);
            }

            const data = await resp.json();
            if (data.error) {
                throw new Error(data.error.message || "Error RPC");
            }
            return data.result;
        } catch (err) {
            console.error(`Error llamando a ${method}:`, err);
            throw err;
        }
    }

    // Actualización de estado de conexión
    function setOnline(online) {
        isConnected = online;
        if (online) {
            rpcStatusDot.className = "status-indicator online";
            rpcStatusText.innerText = "Conectado";
        } else {
            rpcStatusDot.className = "status-indicator offline";
            rpcStatusText.innerText = "Desconectado";
        }
    }

    // Formateo de cantidades ROTS (1 ROTS = 100,000,000 atomic)
    function formatAtomic(atomic) {
        if (atomic === undefined || atomic === null) return "0.00000000 ROTS";
        const val = Number(atomic) / 100000000;
        return val.toLocaleString("en-US", { minimumFractionDigits: 8, maximumFractionDigits: 8 }) + " ROTS";
    }

    function truncateHex(hex, front = 10, back = 8) {
        if (!hex || hex.length <= front + back) return hex || "";
        return `${hex.slice(0, front)}...${hex.slice(-back)}`;
    }

    // Carga de métricas de red
    async function fetchNetworkInfo() {
        try {
            const info = await rpcCall("rots_getNetworkInfo");
            setOnline(true);
            if (info) {
                valBlockHeight.innerText = info.block_height !== undefined ? `#${info.block_height}` : "--";
                valChainId.innerText = `Red: ${info.chain_id || 'rots-mainnet-1'}`;
                valStaked.innerText = formatAtomic(info.total_bonded_stake);
                valValidators.innerText = `${info.candidates_count || 0} Candidatos | Época ${info.epoch !== undefined ? info.epoch : 0}`;
                valMempool.innerText = `${info.mempool_size || 0} TXs`;
            }
        } catch (e) {
            setOnline(false);
        }
    }

    // Carga de últimos bloques
    async function fetchLatestBlocks() {
        try {
            const blocks = await rpcCall("rots_getLatestBlocks", ["15"]);
            if (!blocks || blocks.length === 0) {
                blocksTableBody.innerHTML = `<tr><td colspan="7" class="text-center loading-text">No se encontraron bloques en la cadena aún.</td></tr>`;
                return;
            }

            let html = "";
            for (const b of blocks) {
                const dateStr = b.timestamp ? new Date(b.timestamp * 1000).toLocaleTimeString() : "--";
                html += `
                    <tr>
                        <td><span class="font-mono">#${b.height}</span></td>
                        <td>
                            <a href="#" class="hash-link view-block-btn" data-height="${b.height}">
                                ${truncateHex(b.block_hash, 12, 10)}
                            </a>
                        </td>
                        <td><span class="font-mono">${b.view}</span></td>
                        <td><span class="font-mono">${b.tx_count}</span></td>
                        <td><span class="font-mono" title="${b.proposer}">${truncateHex(b.proposer, 8, 6)}</span></td>
                        <td><span class="font-mono">${dateStr}</span></td>
                        <td>
                            <button class="btn-sm view-block-btn" data-height="${b.height}">Detalles</button>
                        </td>
                    </tr>
                `;
            }
            blocksTableBody.innerHTML = html;

            // Enlazar botones de ver bloque
            document.querySelectorAll(".view-block-btn").forEach(el => {
                el.addEventListener("click", (ev) => {
                    ev.preventDefault();
                    const height = el.getAttribute("data-height");
                    openBlockModal(height);
                });
            });
        } catch (e) {
            console.error("Error al cargar últimos bloques:", e);
        }
    }

    // Apertura del modal de detalle de bloque
    async function openBlockModal(height) {
        modalBlockTitle.innerText = `Cargando Bloque #${height}...`;
        modalBlockBody.innerHTML = `<p class="loading-text">Consultando información criptográfica del bloque...</p>`;
        blockModal.classList.remove("hidden");

        try {
            const block = await rpcCall("rots_getBlockByNumber", [String(height), "true"]);
            if (!block) {
                modalBlockBody.innerHTML = `<p class="broadcast-feedback error">Bloque no encontrado.</p>`;
                return;
            }

            modalBlockTitle.innerText = `Bloque #${block.height} (Consenso BFT Finalizado)`;
            let dateStr = block.timestamp ? new Date(block.timestamp * 1000).toUTCString() : "--";

            let txListHtml = "";
            if (block.transactions && block.transactions.length > 0) {
                txListHtml = block.transactions.map((tx, idx) => {
                    const isCb = tx.is_coinbase ? '<span class="metric-badge live-badge" style="margin-left: 0.5rem">Coinbase Emisión</span>' : '';
                    const outsHtml = tx.outputs ? tx.outputs.map(out => `
                        <div style="margin-left: 1rem; font-size: 0.78rem; border-left: 2px solid var(--border-subtle); padding-left: 0.5rem; margin-top: 0.2rem;">
                            ➔ <strong>${out.formatted || formatAtomic(out.amount)}</strong> para <span class="font-mono" title="${out.recipient}">${truncateHex(out.recipient, 16, 12)}</span>
                        </div>
                    `).join("") : "";

                    return `
                        <div style="background: var(--bg-card); padding: 0.75rem; border-radius: var(--radius-sm); margin-bottom: 0.5rem; border: 1px solid var(--border-subtle)">
                            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.3rem;">
                                <div>
                                    <span class="font-mono" style="font-weight: 700; color: var(--accent-cyan);">${idx + 1}. TX: ${truncateHex(tx.tx_id, 16, 12)}</span>
                                    ${isCb}
                                </div>
                                <span class="font-mono" style="font-size: 0.75rem; color: var(--text-muted);">${tx.inputs_count} Entradas | ${tx.outputs ? tx.outputs.length : 0} Salidas</span>
                            </div>
                            <div class="font-mono" style="font-size: 0.72rem; color: var(--text-muted); word-break: break-all; margin-bottom: 0.4rem;">
                                ID Completo: ${tx.tx_id}
                            </div>
                            ${outsHtml}
                        </div>
                    `;
                }).join("");
            } else {
                txListHtml = "<p>Sin transacciones.</p>";
            }

            modalBlockBody.innerHTML = `
                <div style="display: flex; flex-direction: column; gap: 0.75rem;">
                    <div>
                        <strong style="color: var(--text-secondary); font-size: 0.8rem; text-transform: uppercase;">Hash de Bloque (BLAKE3-512):</strong>
                        <div class="font-mono" style="word-break: break-all; background: var(--bg-card); padding: 0.5rem; border-radius: 4px; font-size: 0.82rem; margin-top: 0.2rem;">${block.block_hash}</div>
                    </div>
                    <div>
                        <strong style="color: var(--text-secondary); font-size: 0.8rem; text-transform: uppercase;">Bloque Padre (Parent Hash):</strong>
                        <div class="font-mono" style="word-break: break-all; background: var(--bg-card); padding: 0.5rem; border-radius: 4px; font-size: 0.82rem; margin-top: 0.2rem;">${block.parent_hash}</div>
                    </div>
                    <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 0.75rem;">
                        <div>
                            <strong style="color: var(--text-secondary); font-size: 0.8rem;">Vista BFT:</strong>
                            <div class="font-mono" style="font-size: 1rem; font-weight: 700;">${block.view}</div>
                        </div>
                        <div>
                            <strong style="color: var(--text-secondary); font-size: 0.8rem;">Transacciones:</strong>
                            <div class="font-mono" style="font-size: 1rem; font-weight: 700;">${block.tx_count}</div>
                        </div>
                        <div>
                            <strong style="color: var(--text-secondary); font-size: 0.8rem;">Marca Temporal:</strong>
                            <div class="font-mono" style="font-size: 0.82rem;">${dateStr}</div>
                        </div>
                    </div>
                    <div>
                        <strong style="color: var(--text-secondary); font-size: 0.8rem; text-transform: uppercase;">Raíz de Merkle de Transacciones:</strong>
                        <div class="font-mono" style="word-break: break-all; font-size: 0.75rem; color: var(--text-muted);">${block.tx_merkle_root}</div>
                    </div>
                    <div>
                        <strong style="color: var(--text-secondary); font-size: 0.8rem; text-transform: uppercase;">Compromiso de Estado UTXO:</strong>
                        <div class="font-mono" style="word-break: break-all; font-size: 0.75rem; color: var(--text-muted);">${block.state_root}</div>
                    </div>
                    <div>
                        <strong style="color: var(--text-secondary); font-size: 0.8rem; text-transform: uppercase;">Proponente de Bloque:</strong>
                        <div class="font-mono" style="word-break: break-all; font-size: 0.75rem; color: var(--text-secondary);">${block.proposer}</div>
                    </div>
                    <hr style="border: 0; border-top: 1px solid var(--border-subtle); margin: 0.5rem 0;">
                    <div>
                        <h4 style="margin-bottom: 0.6rem; font-size: 0.95rem;">Transacciones en el Bloque</h4>
                        ${txListHtml}
                    </div>
                </div>
            `;
        } catch (e) {
            modalBlockBody.innerHTML = `<p class="broadcast-feedback error">Error al cargar bloque: ${e.message}</p>`;
        }
    }

    // Búsqueda Universal
    async function handleSearch() {
        const query = searchInput.value.trim();
        if (!query) return;

        searchResultArea.classList.remove("hidden");
        resultContent.innerHTML = `<p class="loading-text">Buscando '${query}' en la cadena...</p>`;

        // Si es número (altura)
        if (/^\d+$/.test(query)) {
            try {
                const block = await rpcCall("rots_getBlockByNumber", [query, "true"]);
                if (block) {
                    renderSearchResultBlock(block);
                    return;
                }
            } catch (e) {}
        }

        // Si es hash de 128 hex chars (Hash512)
        if (/^[a-fA-F0-9]{128}$/.test(query)) {
            // Probar como hash de bloque
            try {
                const block = await rpcCall("rots_getBlockByHash", [query, "true"]);
                if (block) {
                    renderSearchResultBlock(block);
                    return;
                }
            } catch (e) {}

            // Probar como dirección de billetera
            try {
                const balance = await rpcCall("rots_getBalance", [query]);
                const utxos = await rpcCall("rots_getUtxos", [query]);
                renderSearchResultWallet(query, balance, utxos);
                return;
            } catch (e) {}
        }

        resultContent.innerHTML = `
            <div class="broadcast-feedback error">
                No se encontró ningún bloque, transacción o billetera correspondiente a la consulta: <strong>${query}</strong>.
            </div>
        `;
    }

    function renderSearchResultBlock(block) {
        resultContent.innerHTML = `
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem;">
                <h3>Bloque Encontrado: #${block.height}</h3>
                <button class="btn-primary btn-sm view-block-btn" data-height="${block.height}">Ver Bloque Completo</button>
            </div>
            <div class="font-mono" style="font-size: 0.85rem; line-height: 1.8;">
                <div><strong>Hash:</strong> ${block.block_hash}</div>
                <div><strong>Transacciones:</strong> ${block.tx_count}</div>
                <div><strong>Proponente:</strong> ${block.proposer}</div>
            </div>
        `;
        resultContent.querySelector(".view-block-btn").addEventListener("click", () => {
            openBlockModal(block.height);
        });
    }

    function renderSearchResultWallet(addr, balance, utxos) {
        const utxoRows = utxos && utxos.length > 0 ? utxos.map(u => `
            <tr>
                <td class="font-mono">${truncateHex(u.tx_id, 16, 12)}</td>
                <td class="font-mono">${u.index}</td>
                <td class="font-mono">${formatAtomic(u.amount)}</td>
            </tr>
        `).join("") : '<tr><td colspan="3" class="text-center">No hay UTXOs activos para esta dirección.</td></tr>';

        resultContent.innerHTML = `
            <div style="margin-bottom: 1rem;">
                <h3>Billetera Soberana Encontrada</h3>
                <div class="font-mono" style="word-break: break-all; font-size: 0.78rem; color: var(--accent-cyan); margin-top: 0.3rem;">
                    ${addr}
                </div>
            </div>
            <div style="display: flex; gap: 2rem; margin-bottom: 1.2rem; background: var(--bg-card); padding: 1rem; border-radius: var(--radius-sm);">
                <div>
                    <span style="font-size: 0.75rem; color: var(--text-secondary); text-transform: uppercase;">Saldo Confirmado:</span>
                    <div class="font-mono" style="font-size: 1.3rem; font-weight: 700; color: var(--accent-green);">
                        ${balance.formatted || formatAtomic(balance.atomic)}
                    </div>
                </div>
                <div>
                    <span style="font-size: 0.75rem; color: var(--text-secondary); text-transform: uppercase;">Salidas no Gastadas (UTXOs):</span>
                    <div class="font-mono" style="font-size: 1.3rem; font-weight: 700;">
                        ${utxos ? utxos.length : 0}
                    </div>
                </div>
            </div>
            <h4 style="margin-bottom: 0.5rem; font-size: 0.88rem;">Detalle de UTXOs Disponibles</h4>
            <table class="data-table">
                <thead>
                    <tr><th>Tx ID Padre</th><th>Índice Salida</th><th>Monto</th></tr>
                </thead>
                <tbody>${utxoRows}</tbody>
            </table>
        `;
    }

    // Consulta de billetera en barra lateral
    async function handleWalletQuery() {
        const addr = walletQueryInput.value.trim();
        if (!addr) return;

        try {
            const balance = await rpcCall("rots_getBalance", [addr]);
            const utxos = await rpcCall("rots_getUtxos", [addr]);

            walletBalanceDisplay.innerText = balance.formatted || formatAtomic(balance.atomic);
            walletUtxoCountDisplay.innerText = utxos ? utxos.length : 0;
            walletQueryResult.classList.remove("hidden");
        } catch (e) {
            alert(`Error al consultar dirección: ${e.message}`);
        }
    }

    // Transmisión de transacción en bruto
    async function handleBroadcastTx() {
        const hex = rawTxInput.value.trim();
        if (!hex) return;

        broadcastResult.classList.remove("hidden");
        broadcastResult.className = "broadcast-feedback";
        broadcastResult.innerText = "Transmitiendo a validadores...";

        try {
            const txId = await rpcCall("rots_sendRawTransaction", [hex]);
            broadcastResult.className = "broadcast-feedback success";
            broadcastResult.innerText = `¡Transacción aceptada por mempool! TxId: ${txId}`;
            rawTxInput.value = "";
            fetchNetworkInfo();
        } catch (e) {
            broadcastResult.className = "broadcast-feedback error";
            broadcastResult.innerText = `Error: ${e.message}`;
        }
    }

    // Inicialización y eventos
    function init() {
        rpcUrl = rpcEndpointInput.value.trim();

        btnConnect.addEventListener("click", () => {
            rpcUrl = rpcEndpointInput.value.trim();
            fetchNetworkInfo();
            fetchLatestBlocks();
        });

        btnRefresh.addEventListener("click", () => {
            fetchNetworkInfo();
            fetchLatestBlocks();
        });

        btnSearch.addEventListener("click", handleSearch);
        searchInput.addEventListener("keydown", (e) => {
            if (e.key === "Enter") handleSearch();
        });

        btnCloseResult.addEventListener("click", () => {
            searchResultArea.classList.add("hidden");
        });

        btnQueryWallet.addEventListener("click", handleWalletQuery);
        btnBroadcastTx.addEventListener("click", handleBroadcastTx);

        btnModalClose.addEventListener("click", () => {
            blockModal.classList.add("hidden");
        });
        blockModal.addEventListener("click", (e) => {
            if (e.target === blockModal) blockModal.classList.add("hidden");
        });

        // Primer ciclo
        fetchNetworkInfo();
        fetchLatestBlocks();

        // Sondeo periódico cada 3.5 segundos
        if (pollInterval) clearInterval(pollInterval);
        pollInterval = setInterval(() => {
            fetchNetworkInfo();
            fetchLatestBlocks();
        }, 3500);
    }

    document.addEventListener("DOMContentLoaded", init);
})();
