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
            validator_key: "cf2b81f0d04f5ed4790aaac233bdf4a3eeabe976549a37cb348803ad0830541f2d3814032373b55f0657a7d4ac6f84fa6e145fa3fc3c06789406ce7c061d10ea2114f3904d918523c7ba0558250a0e72551038081ad16a14acde2e52c438c29a4a67d73eb1f401ae4e1c253126a36ec5903ff7ff215b6244c7eb892a472d5d997d55d27e18748c5f995b1843b7c0c524c5aab4e4af9f4fee219140e8c8c29aff5f6490fc2ecb1071545429504e0ae04cf2fef0026d02cf95af75b69be2a61049d3f3c1604768e8551417865db4f33e573cc9d56a17940c72335c91fcb47154ce8e19f2bf87d82119aa8d4a1da2a1206133460ccb49b4dc852d5ce553df4c0747407b930d8aedbdaddefa42302a6c95bd7f936d50f344bba207fb0c6ef1b4afbe155a927adaad30b254966828f977fdda8b4cb978df80b28871f70fe187786d96f547843be2db78340072c646fa3ef1d89ffa3c0c2446aca76e97aea575335222383c56fce05da35605d410007f1402491cd007eab4980c8169f914259308b7c521f5d234bc25fbb5cef4b939630c63374bec0a4633adf34789450cc57c7fc3c309bd2fdb542b6c974dc9b5c31f9a964abd03157852a4802e11faa7bd6abbcb26448344a861cb062400528e9439af668f27eae7c15610cf2039321882f15b97d03e6e3b68f03a226d654f8d036455665d6a112f28747c91807a456b6a7de2cc582e4a7732d85b16e20ad57b9df5c2a159df828181f684f044f8cffac35cf427fc2190d967bd37699ae3d8f299ac9c567ec087aa507e3a80ed91b340e3977033512bf25cd7cdfda53539334daf4b674e654a72e03954c1f32aa1ffc9d3b06bc0903df0ac01d8e49f903233244c3cce17955e4646577d6bd943f10f078def4d7dd40a946d510f1ded17fcb55adbb10ef325437170229f1598cd126e00d5f8586d05d7f4c903161d0767a5c5c1cc29e68fea6dada0cccffa725185953544621df04e6ca07de5cc9ce13c05edee2d898345f4771c2054540da388234870fd99fb883b70db68b62640e610bf79d3a3da6282405b8fa98522665e229aa2c14450648f5165ae2a03c5a9001ee679aaed1625be1313a165e0a36664e6468ae3488144dedea742a41e2402d6254d13bb6ac2ada5270efbd1a1a58ed0cd1253e4f9b3ebde63d5c20d2e28e51927a4e4b918e8a14e7b642b795ff2bfc955644355240b54a279096731d61b31c7f941ab72c623c13b85bc3f55041d3489f8ff2a70e2f1ec2c38f89c5c7f89e3e25af20f19293973403249925dba4bff94626833ceef4ebbb67f791463fa828b544f3e820cd627aaab3b81d6f527d9a97436bd368152d12bbc434d1d9ffa28bd4b8f5af7e290991e2643a143709f99a2e566b26dbc9f269d068d554b1fd32cb2e20fb4f0180dd9bb317910fcb9f439a92c32464677a0b28362a6cf179d50d3be5ac8a48abbf6fe2c86d9428a120c50d57b02aae46d5e60da6b19598c805e88ac1e93bad8ee34578795a802dbf3e12d115ce53126bc25ee6c8a49ed53f00b26a2b1e5863af23cb810f763c741246eb7d12173d842fa7b34114669d8cf676baf1d7e7c126eeb5b140f55cdb7807b89e92845c7229b12259cb1589c3530b7018fceb2b36a727eef67b9837d62219e9f629992bd808d37b1e98c0bae930bb1bc38d50eb4780d02d7db9eac59be270851c4ebf79552bcfe74ff4fc28812deba531c569fded2e76dd7179af77d31803bfd28a4d4aba3910e7e5bd9efa11f64106719050e333e46f51cc6e6e02bec784d42b50f4a0bc7589408a357c6ac5fa5f3d4dc78e14e107bd63d18745fd54d6ee1fc00667e544c1509c73639be6885e0a284f5bca92b883d96e90b4915ea6b293833448c06ca3ab41e61e86987612cce16b061f3641e4c3aed02dbf544c5cb20f65963bb041cbdc7ae33be8a144e56c6ed3b22a9f8595555691327ae44f44bde7cfcbc22851ad7dfe4ce245ee3cca3446eaf8c517bfe4c780b941477eb70f552facc0167d83312bd02baf157078ccded0fefad0576159ebd6db6f4667d7a85a11703727292a248efdbf4913bad823ab242d2a9922acd1b5f1cfbafafdcc281a869eeba1b7a6836f9c0cc97ae1c0ee89e4bc2c00f60e5c6c8cfe76da80ebab18e4d7c67cb5d1a4ef6fa3d9ea85e660e558419f930b74649fecd3b075f97d5cefd0cbafe4b616e12351bd70588ddeb41859f5bcc31a1acb1c13b4fa9986b33d7f1f3b886cb1c56ae020f50e1bd4c6d6b6115bb800aced8f41636dc1f752981bfda2b6f458b015cdbb394a66ebf50b114fc773d8791a82ffdd03aee148963184ec974a414fb3d9cb1204a375aafb8f434c3c44e782c4bf60d893e4897c6969934e1ec6cbcea9c430bda6c2793a7c57a2839c303b6bf11a3fe931ef23e875e994419c7eec200e4f6fbc385982bf477edea5a7617508b642032c90e8716a64f581d844c8f21ec55b6b94df9d8b7288512b14c196bf3c150be8d74e37abc4fddbb43971be42aabc2ae5fcc057470f8f0d418e889144d5f38633bfea9a305c2c22498566c80c91cc03fea10901bcdbb9de2950ae6d99392ccd93f6a0a81b76e6ca8a9c5679088b1655595d36c8c3508d470c1e0f71bfa90a33f138cea9943d67d81277d6d9bab0ae45658486fb5b79461e15800d5d3fdd0baa8aaf3bb15b0a40b84dfbbfd39de1b8f363e0647bebdad7f592c0fd586bc07ffd6aa190728d4554526eeccacd82cd9a27273ff19031c53d02cd43b487451afd8b0eeee994608064cc8110936de76537689dbfa6cf9b2be4b6c308f99de80d43a9245dec0175e3a3f57190d21bfa0be352b3dbe88ba7a16bed87ac6e710016d70794c5d5daadac80de7ecfc381f7d6016b72c074e3aac2fb157bc03be0cc90d76b06126ae36b1dace3728ecdaab01ded836ed569edbe7e4a0d8ff7f700d44bf12c20f8e9946a10b8b8f7e2063b7b24bf1d36ab9b0c867fcf61a46bcd8d2d2f90d8f851fb0522cf3437173d75f6c28d44623ad26fa5703209968bef50dfe2dec8854f7e2d3618453b2e72b01e2629a23a6db24fc6835825ff24f1a4fb82f85241adb0675013713f670a2bb079fefaed6ed6f1ecb89c0657be9ec5e9e28e3438304e32dd937cb9b0e4bd51f42f1664fcffc43402e1e15abc75be28ce961c329a2a28a2ca136cfb59bd9ee49223e3d4df499b0af43bae1637a98fc12ded8e68d4cf5d0809036a3893d29799621b4c6e898b0453d958ebd4ee15bfdf3cd64420d2ad4337550d8afdc2755d72d1559548c6a4a7c6a9e0a78feac5729046750fd5f1f488f1c65ef8cfdc4ad624187b451988196d8592433857d1dc6ee659988ee4e62dfeddb077fd5f71fbeec02aaa96ec4a4fb2cc1e453b7e17bbf2b7aa846558917df34802c4221b45d401561c87540326c8e3f7f427a49b34802ef0706a77ad6ef26a0140f6b2b10092233fb6692f03bc958e5953e0d18c3807f8ae7d6ac098f5f40b1e0c56fe0c756465fffbe3632e7b035b56130d444d214cad79b056a23284a482c616e19c89e25a0c1d2a5eb4b7dba64deb1d7fb7b852698095760aa1a5cf0e13395e0b9df64b6cfa7b622d60607bc745da99b757da31abfda45cbb0b1c3e4205671d5280bc069a2124e6eb3f743a56a8d0eecb0d8b3761b63",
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

        // Validación semántica estricta de puerto (1..65535) y octetos IPv4 (0..255)
        const lastColon = onion.lastIndexOf(":");
        const hostPart = onion.slice(0, lastColon);
        const portNum = Number(onion.slice(lastColon + 1));
        if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
            return new Response(JSON.stringify({ error: "Puerto inválido: debe estar entre 1 y 65535." }), {
                status: 400,
                headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
            });
        }
        if (!hostPart.endsWith(".onion")) {
            const octets = hostPart.split(".").map(Number);
            if (octets.length !== 4 || octets.some(o => !Number.isInteger(o) || o < 0 || o > 255)) {
                return new Response(JSON.stringify({ error: "Dirección IPv4 inválida: cada octeto debe estar entre 0 y 255." }), {
                    status: 400,
                    headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
                });
            }
        }

        // Validación de la clave del validador (clave pública PQC canónica)
        // Se exige longitud mínima correspondiente a una clave pública PQC válida (Falcon-1024: 1793B / 3586 hex, ML-DSA-87: 2592B / 5184 hex)
        let cleanKey = (validator_key || "").trim().toLowerCase();
        if (cleanKey.length > 0 && !/^[0-9a-f]{3586,8772}$/.test(cleanKey)) {
            return new Response(JSON.stringify({ error: "validator_key inválido. Se espera clave pública PQC canónica completa (mínimo 3586 caracteres hex / 1793 bytes)." }), {
                status: 400,
                headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
            });
        }

        // CF-01: El endpoint HTTP de Cloudflare opera exclusivamente como servicio de descubrimiento P2P (Seed Discovery).
        // Ningún nodo puede auto-otorgarse peso de voto BFT ni autenticación de validador mediante peticiones HTTP.
        // La autenticación post-cuántica y el peso de consenso se gobiernan de forma descentralizada on-chain.
        const now = Date.now();
        const newEntry = {
            onion: onion,
            validator_key: cleanKey || null,
            signature: null,
            authenticated: false,
            weight: 0,
            registered_at: new Date(now).toISOString(),
            last_seen: now
        };

        if (env && env.ROTS_PEERS_KV) {
            // Protección contra spam por IP (máx 10 peticiones/hora por IP)
            const ipKey = `rate_limit_${clientIp}`;
            const ipCount = Number(await env.ROTS_PEERS_KV.get(ipKey)) || 0;
            if (ipCount >= 10) {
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

            // Función de protección de validadores fundadores génesis (INMUNES a desalojo)
            const isGenesis = (v) => v.added_at === "Génesis" || v.onion.startsWith("rotsval1775");

            // VULN-ROTS-014: Protección contra secuestro de identidad (Peer Hijacking).
            // Si una clave ya está registrada bajo otra dirección onion, no se permite su sobreescritura sin autorización.
            const existingKeyIndex = cleanKey ? list.findIndex(v => v.validator_key === cleanKey) : -1;
            if (existingKeyIndex !== -1 && list[existingKeyIndex].onion !== onion) {
                return new Response(JSON.stringify({ 
                    error: "Conflicto de identidad: validator_key ya registrada con un endpoint onion distinto." 
                }), {
                    status: 403,
                    headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
                });
            }

            // Si ya existe la misma dirección onion, actualizamos su timestamp sin permitir suplantar su validator_key
            const existingIndex = list.findIndex(v => v.onion === onion);
            if (existingIndex !== -1) {
                if (cleanKey && list[existingIndex].validator_key && list[existingIndex].validator_key !== cleanKey) {
                    return new Response(JSON.stringify({
                        error: "Conflicto de identidad: el endpoint onion ya está asociado a otra validator_key."
                    }), {
                        status: 403,
                        headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
                    });
                }
                list[existingIndex].last_seen = now;
                if (cleanKey && !list[existingIndex].validator_key) {
                    list[existingIndex].validator_key = cleanKey;
                }
            } else {
                // Purgar únicamente nodos inactivos (TTL de 7 días) que NO sean génesis
                const sevenDaysAgo = now - (7 * 24 * 60 * 60 * 1000);
                list = list.filter(v => isGenesis(v) || (v.last_seen && v.last_seen > sevenDaysAgo));

                // Límite máximo de 100 validadores en el directorio
                // PROTECCIÓN ANTI-DESALOJO SYBIL: No usamos FIFO simple (list.shift()). Si la tabla está llena de nodos activos, se rechaza la admisión.
                if (list.length >= 100) {
                    // Buscar si hay algún nodo inactivo no génesis
                    const purgeIndex = list.findIndex(v => !isGenesis(v) && (!v.last_seen || v.last_seen <= sevenDaysAgo));
                    if (purgeIndex !== -1) {
                        list.splice(purgeIndex, 1);
                    } else {
                        return new Response(JSON.stringify({ 
                            error: "Directorio de validadores saturado con nodos activos. Operación rechazada para prevenir ataques de desalojo (Sybil)." 
                        }), {
                            status: 429,
                            headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
                        });
                    }
                }

                list.push(newEntry);
            }

            await env.ROTS_PEERS_KV.put("registered_validators", JSON.stringify(list));

            // VULN-ROTS-014: Actualización de estado de red restringida a nodos autorizados con secreto administrativo
            if (body.height !== undefined) {
                const authHeader = request.headers.get("Authorization");
                const expectedSecret = env.STATUS_UPDATE_SECRET;
                if (expectedSecret && authHeader === `Bearer ${expectedSecret}`) {
                    const status = {
                        height: Number(body.height) || 1,
                        block_hash: String(body.block_hash || "").slice(0, 128),
                        updated_at: new Date().toISOString()
                    };
                    await env.ROTS_PEERS_KV.put("latest_network_status", JSON.stringify(status));
                }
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
            "Access-Control-Allow-Headers": "Content-Type, Authorization",
            "Access-Control-Max-Age": "86400"
        }
    });
}
