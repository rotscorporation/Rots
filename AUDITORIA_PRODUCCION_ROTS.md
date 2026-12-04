# Auditoría criptográfica y de producción de ROTS 2

**Fecha:** 2026-12-03 · **Alcance:** los 18 crates del workspace, `contracts/`, `explorer/`, `deploy/`, `Dockerfile`/`docker-compose.yml` y `distribuible/`
**Referencias:** `docs/ROTS_WHITEPAPER_ES.md`, `docs/PLAN_CIRCUITO_AIR_AVANZADO.md`, auditorías previas (`AUDITORIA_DE_SEGURIDAD.md`, `docs/reauditoria-criptografia-rots.md`)

> [!CAUTION]
> **Dictamen: NO APTO PARA PRODUCCIÓN NI PARA DISTRIBUCIÓN.** Hay **19 hallazgos críticos**. Los más graves son: claves privadas del comité completo dentro del paquete distribuible, un fallo de seguridad en HotStuff, envenenamiento del estado UTXO durante State Sync, nullifiers sin vínculo criptográfico, slashing fuera de consenso y binarios distribuidos más viejos que el código fuente.

> [!NOTE]
> **Método.** Los archivos del núcleo STARK/AIR (`rots-crypto-zk/src/stark/*`, `range/proof.rs`, `pedersen/*`, `accumulator/tree.rs`) los audité yo línea por línea. Los demás crates los revisaron 4 subagentes de investigación en paralelo. De sus hallazgos críticos, comprobé yo mismo directamente en el código los siguientes: C-BFT-01, C-STOR-01, C-UTXO-01, C-WEB-01 y C-DIST-02. Los marcados **[sub]** vienen del informe del subagente, que cita archivo y línea, pero yo no los revisé uno por uno. **No ejecuté tests ni entrenamientos**: este informe es solo análisis estático.

---

## 1. Requisito central: ¿el STARK prueba que los bits reconstruidos coinciden con el compromiso?

### Respuesta: **SÍ, se prueba dentro del circuito. La parte de rango/apertura es correcta, pero el resto de la cadena confidencial no.**

```mermaid
flowchart LR
    A["bits b_i (filas 0..31)"] -->|"b(b-1)=0"| B["acc_next = 2·acc + b"]
    B -->|"fila 32: s[0..4] = acc[0..4]"| C["Estado Poseidon2 inicial<br/>s[4..8]=blinding, s[8..12]=DOMINIO"]
    C -->|"M_E + 4 completas + 22 parciales + 4 completas"| D["fila 63: s[0..4]"]
    D -->|"== commitment.limbs"| E["PedersenCommitment público"]
```

**Lo que verifiqué en [confidential_air.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-crypto-zk/src/stark/confidential_air.rs) (`RangeCommitmentAir`, líneas 272-544):**

| Restricción | Líneas | Estado |
|---|---|---|
| Booleanidad `b(b-1)=0` en filas 0..31 | 320-325 | ✅ |
| Bits por encima de `num_bits` forzados a 0 (`bit_pos = 32k + 31 - i`, coherente con limbs LE) | 234-245, 328-332 | ✅ |
| `acc[0]=0` y `acc_{i+1}=2acc_i+b_i` (limbs de 32 bits ⇒ sin *wrap-around* mod p) | 335-349 | ✅ |
| **Enlace `s[0..4] == acc[0..4]` en la fila 32** (bits → entrada de Poseidon2) | 352-356 | ✅ |
| Capacidad `s[8..12] == POSEIDON2_DOMAIN_COMMIT` | 359-363 | ✅ |
| Permutación completa con constantes de ronda seleccionadas por fila | 373-401 | ✅ (coincide con `poseidon2_trace_rows`) |
| **Frontera `s[0..4] == commitment.limbs` en la fila 63** | 404-408 | ✅ |
| Evaluación OOD idéntica a la del coset (prover/verificador) | 416-543 | ✅ |
| Grado: `sel·(s+rc)^7` ⇒ `8(N-1)`, Q < `7N` y 7 segmentos con blowup 8 | 37-38, air_deep 120 | ✅ |
| Entradas públicas (`num_bits`, limbs del compromiso, dimensiones) absorbidas antes de α | 265-270, air_deep 154-159 | ✅ |

**`ConfidentialTxAir`** (líneas 557-1381): abre cada compromiso de entrada y salida, aplica rango de 128 bits a cada uno y conserva el balance en ℤ. Revisé la solidez de los *carries*: `|bal_k| < 2^47`, `c = c_pos - c_neg` con `c_pos, c_neg < 2^16`, y ambos lados de las ecuaciones de la fila `ce` están muy por debajo de p. Por lo tanto, la igualdad en 𝔽ₚ ⇒ igualdad en ℤ ⇒ $\sum v_{in} = \sum v_{out} + fee$. ✅ El `sighash` queda ligado vía Fiat-Shamir (línea 940). ✅

### Hallazgos del subsistema STARK (auditoría propia)

| ID | Sev. | Hallazgo | Ubicación |
|---|:---:|---|---|
| ZK-01 | 🔴 CRÍTICA | **El nullifier, `pqc_commitment` y la hoja del acumulador NO están dentro del STARK.** El AIR prueba rango y balance sobre `output.commitment` (Poseidon2). Pero el acumulador guarda `pqc_commitment` (BLAKE3) y el gasto se autoriza con `branch.leaf_index` en claro, más `hash512(public_key) == leaf_owner`. Nunca se comprueba `nullifier == PqcNullifier::compute(sk, C, ρ)`: cualquier valor de 64 B no repetido se acepta. Consecuencias: (a) no hay anonimato, porque el índice de hoja y la clave pública se publican; (b) un emisor puede adjuntar un `pqc_commitment`/`encrypted_payload` que no corresponde al `commitment` y quemar los fondos del receptor. | [verifier.rs:64-150](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/verifier.rs#L64-L150), [nullifier.rs:32](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-crypto-zk/src/nullifier.rs#L32) |
| ZK-02 | 🟠 ALTA | **`StarkQcProof` no prueba nada útil.** Las columnas de pesos `w_lo/w_hi` no tienen rango ni están ligadas al `ValidatorSet` ni al `bitfield`. Los bits de `diff` se comparan contra un valor que el verificador ya conoce. Hoy no se explota porque `verify_stark_aggregated` vuelve a verificar todas las firmas PQC y la prueba se descarta (`consensus_worker.rs:620`). Si se usa para comprimir QCs, permite forjar quórum. Además, `verify()` acepta el umbral que declara la propia prueba. | [qc_stark.rs:188-318, 438-449](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-crypto-zk/src/stark/qc_stark.rs#L188-L318) |
| ZK-03 | 🟡 MEDIA | **Margen de seguridad de FRI:** 36 consultas con ρ=1/8 dan unos **108 bits conjeturados** (*proximity gaps*), pero solo unos **54 bits demostrables** (cota de Johnson), y no hay *grinding*/PoW. Para mainnet: ≥ 80 consultas o *grinding* de 20+ bits. | [air_deep.rs:24](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-crypto-zk/src/stark/air_deep.rs#L24) |
| ZK-04 | 🟡 MEDIA | **Zero-Knowledge no demostrado formalmente.** Solo se ciegan filas de la traza (≥ 96/192 filas aleatorias frente a 74 aperturas + 2 OOD). No hay polinomio de enmascaramiento para el cociente ni para la composición DEEP, y los segmentos Q_j se abren sin cegar. | confidential_air.rs:44, 224-229, 802-807 |
| ZK-05 | 🟡 MEDIA | **DoS del verificador:** `precompute_lagrange_table` hace 1 inversión 𝔽ₚ² por fila activa (más una inversión de N por llamada, en `eval_lagrange_at_ext2`). Con `MAX_TX_SIDE_UTXOS = 16 384` serían unos 2,1 M de inversiones por verificación. Hace falta inversión por lotes y un límite de entradas/salidas por TX acorde a bloques de 4 s. | confidential_air.rs:41, 72-86; goldilocks.rs:537-546 |
| ZK-06 | 🟡 MEDIA | **Parámetros Poseidon2 propios y no auditados:** la diagonal interna `[-2,1,2,4,…,1024]` no es la de Plonky3/HorizenLabs. No hay prueba de invertibilidad ni de ausencia de subespacios invariantes, ni vectores de prueba contra una implementación de referencia. | [poseidon2.rs:35-48](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-crypto-zk/src/stark/poseidon2.rs#L35-L48) |
| ZK-07 | 🔵 BAJA | `RangeProof::verify` usa el `num_bits` que declara el probador. La política (64/128) debería fijarla quien llama. | range/proof.rs:94-107 |
| ZK-08 | 🔵 BAJA | `GoldilocksField::inv(0)` en *release* devuelve 0 en silencio (`debug_assert`). `GoldilocksExt2::inv` provoca *panic*. Ninguno es alcanzable con z fuera del dominio, pero conviene usar `try_inv`. | goldilocks.rs:129-132, 290-293 |
| ZK-09 | ⚪ INFO | `RangeProof` por salida es redundante: `ConfidentialTxAir` ya prueba rango y apertura de todas. Los nombres `PedersenCommitment`/`ExcessSignature`/`Scalar` llevan a confusión (no hay homomorfismo; es un compromiso hash). Hay código muerto: `air.rs` y `fri.rs` (FRI 𝔽ₚ de 64 bits), y `BitProof`. | lib.rs, range/proof.rs:181-183 |

---

## 2. Hallazgos críticos del resto del sistema

| ID | Componente | Hallazgo | Ubicación |
|---|---|---|---|
| **C-BFT-01** ✔︎ | Consenso | El líder vota su propia propuesta con `record_vote` y **no** con `record_vote_and_lock`. No fija `locked_qc` ⇒ rompe la invariante de seguridad de 2-Chain HotStuff. | [consensus_worker.rs:365-368](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-node/src/cluster/consensus_worker.rs#L365-L368) |
| C-BFT-02 [sub] | Consenso | El slashing por equivocación se aplica **localmente** con `update_validator_set`, sin evidencia en la cadena ⇒ distintos nodos terminan con distinto `ValidatorSet` ⇒ partición permanente. | consensus_worker.rs:577-612 |
| C-BFT-03 [sub] | Consenso | `previous_validator_set` nunca expira en `BftEngine`. Los votos de comités viejos se mezclan, y falta la guarda `u64::MAX` en votos/QC/TC ⇒ un comité retirado puede forjar QC/TC y bloquear la viveza. | engine.rs:571-595 |
| C-BFT-04 [sub] | Consenso | Los UTXOs de unbonding se insertan **fuera** de `BlockApplicator` y después del commit ⇒ el `state_root` especulativo diverge ⇒ la cadena se detiene. | consensus_worker.rs:849-874 |
| C-BFT-05 [sub] | Sync | `apply_historical_block` no verifica la firma del proponente, el líder ni el QC del propio bloque ⇒ un peer puede inyectar un bloque punta arbitrario. | consensus_worker.rs:919-989 |
| **C-STOR-01** ✔︎ | State Sync | `import_utxo_snapshot_bytes` **escribe el snapshot en disco y borra el WAL antes** de comparar `state_root` ⇒ con un QC público válido y un snapshot falso se envenena el estado al siguiente reinicio. | [network_handler.rs:617-623](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-node/src/cluster/network_handler.rs#L617-L623) |
| C-NET-01 [sub] | P2P | ML-KEM-1024 efímero sin autenticar, `require_peer_auth: false` en producción, firma de desafío no ligada al transcript y sin comprobación de pertenencia al comité ⇒ MITM. | connection.rs:185-230, server_daemon.rs:242 |
| **C-UTXO-01** ✔︎ | UTXO | Nullifier arbitrario (ver ZK-01). | verifier.rs |
| C-UTXO-02 [sub] | Mempool / crList | Una TX transparente acepta un `merkle_branch` falso, que se ignora on-chain pero reserva la hoja en la mempool y permite saltarse las `crLists`. | set.rs:417-496, inclusion_list/validator.rs:78-107 |
| C-UTXO-03 [sub] | Estado | `state_root` no compromete `StakingPool` ni `AccountLedgerState`. | set.rs:322-372 |
| C-STK-01 [sub] | Staking | Fondos confiscados nunca reciclados (`recycled_portion = 0`); recompensas borradas sin contabilizar. | block_applicator.rs:44, pool.rs:652-660 |
| C-STK-02 [sub] | Monetaria | Stake génesis sin UTXO de respaldo ⇒ el unbonding **crea tokens de la nada** (inflación sobre los 100 M). Depósitos rechazados se queman. | staking/pool.rs:34-48 |
| **C-WEB-01** ✔︎ | Explorer | Si WASM falla, el *fallback* JS genera `public_key == secret_key` (64 B aleatorios) con dirección SHA-512 ⇒ **fondos irrecuperables** y la clave secreta queda en claro en el keystore. Además, WASM falla siempre: `WebAssembly.instantiate(bytes, {})` sin el *glue* de `wasm-bindgen`. | [explorer/index.html:1592-1604](file:///c:/Users/faust/Downloads/R/Rots%202/explorer/index.html#L1592-L1604) |
| C-DIST-01 [sub] | Distribuible | **Las 4 `validator.key` sin cifrar** de `distribuible/cluster/node1..4` coinciden con el 100 % del poder de voto de `distribuible/committee.txt`. `.gitignore` tiene `!/distribuible/validator.key`. | distribuible/cluster/ |
| **C-DIST-02** ✔︎ | Distribuible | `rots-node.exe` (17:55) es **más viejo** que `consensus_worker.rs` (19:57), `set.rs` (19:10) y `air_deep.rs` (19:06). `rots_wasm.wasm` es de las 16:51. Lo que se distribuye no es el código auditado. | distribuible/, explorer/ |
| C-DIST-03 [sub] | Distribuible | De fábrica no funciona: `rots.conf` sin peers ni discovery, y una clave nueva fuera de `committee.txt` ⇒ el nodo queda aislado. | distribuible/rots.conf |
| C-DEP-01 [sub] | Deploy | `deploy/*/instalar_servidor.sh` copia `committee.json` y `node_0/keys/...`, que no existen ⇒ aborta. Y si funcionara, crearía un comité 10/10 con 1 solo nodo. | deploy/*/instalar_servidor.sh:130-132 |
| C-THR-01 [sub] | Anti-MEV | Cada nodo genera **localmente** su propio `ThresholdKeySet` y descarta las cuotas ajenas ⇒ el descifrado colaborativo no funciona entre nodos. | server_daemon.rs:630-736 |

✔︎ = comprobado por mí directamente en el código.

---

## 3. Hallazgos ALTOS (resumen)

- **Consenso/red:** `handle_proposal` clona todo el `UtxoSet` antes de validar firma y líder (DoS). `handle_qc` fija el lock con un QC 1-chain. Los TC no verifican `high_qc ≥ max(high_qc_view)`. El gossip se reenvía sin validación criptográfica (amplificación). `.contains(".onion")` permite saltarse `tor_only`/SSRF. La exención de loopback anula los límites por IP y los baneos sobre Tor. `TorControlClient` puede leer y exfiltrar archivos vía `COOKIEFILE`, admite inyección CRLF y no limita las lecturas.
- **RPC/nodo:** `ctx.db.lock()` se mantiene durante 200-500 lecturas de bloque, lo que bloquea el consenso. `cluster-init` expone RPC en `0.0.0.0` sin autenticación. `validator.key`, `onion_service.key` y `threshold.share` están en claro, sin ACL en Windows.
- **Mempool/staking:** `size_bytes` no cuenta `ownership_proofs` (unos 50 MB por entrada ⇒ OOM). Quedan entradas cifradas zombi si falla `promote_encrypted_to_plain`. Las firmas PQC/STARK se verifican antes de mirar la comisión mínima. `SignedInclusionList` no firma el `wtxid`. `RandomBeacon` es manipulable por el último líder de la época.
- **Cripto base:** las cuotas Shamir no tienen prueba de grado ⇒ descifrado selectivo e inculpación falsa de validadores. El DKG no es verificable. `verify_degree_consistency` acepta IDs duplicados. **[sub]**
- **Contratos:** `RotsVault` permite a 1 solo relayer bloquear un `depositId` para siempre. El `owner` de `WrappedRots` puede acuñar sin quórum y vaciar el pool de conversión.
- **Web/Cloudflare:** `/api/tx` acepta `"PQC_MLDSA87_VALIDATED"` sin verificar nada. La contraseña y la clave secreta quedan en `window`. No hay CSP.
- **Distribución:** no hay `SHA256SUMS` ni firmas. Solo hay binario Windows (el manual promete Linux/macOS). Los `.bat` tienen variables sin comillas (inyección). El RPC del clúster distribuido escucha en `0.0.0.0`. Se empaqueta estado `data/` sucio de ejecuciones anteriores.

Los MEDIOS y BAJOS (≈ 35) se enumeran con archivo y línea en los informes de los subagentes del transcript de esta conversación.

---

## 4. Lo que está bien (verificado)

- **Sin curvas elípticas** en dependencias ni en código (`Cargo.lock` sin dalek/ristretto/bulletproofs/ed25519/secp256k1).
- Aritmética Goldilocks y 𝔽ₚ² correcta. Deserialización con validación canónica y límites (`DeepAirProof::from_bytes`, `PedersenCommitment::from_bytes`).
- Emisión monetaria 100 % entera (`u128`/`U256`, sin `f64`). La suma converge exactamente a 10²⁶ Allianz.
- AEAD BLAKE3 (Encrypt-then-MAC) de la sesión P2P y del umbral está bien construido. ML-KEM-1024 por validador en el cifrado por umbral.
- Validación de coinbase, comisiones y subsidio en `BlockApplicator`, con *rollback*.
- Poda de 31 días = 669 600 bloques de 4 s (coincide con el Whitepaper). Los comentarios con 267 840 bloques están desactualizados.

---

## 5. Hoja de ruta para salir a producción

| Fase | Acciones bloqueantes |
|---|---|
| **0 — Inmediata** | Borrar `distribuible/cluster/*/validator.key` y `data/`, quitar `!/distribuible/validator.key` y rotar el comité. Retirar `rots-node.exe`/`rots_wasm.wasm` publicados. Eliminar el *fallback* JS de billetera. |
| **1 — Cripto ZK** | Llevar al AIR la derivación del nullifier (`Poseidon2(sk‖C‖ρ)`), la pertenencia al acumulador (Merkle Poseidon2 in-circuit, sin `leaf_index` público) y la igualdad `pqc_commitment ↔ commitment`. Subir FRI a ≥ 80 consultas o añadir *grinding*. Añadir enmascaramiento ZK del cociente. Usar parámetros Poseidon2 de referencia con vectores de prueba. Corregir o retirar `StarkQcProof`. |
| **2 — Consenso** | `record_vote_and_lock` en el líder. Evidencia de equivocación on-chain. Unbonding, slashing y reciclaje dentro de `BlockApplicator`. `staking_root` en `state_root`. Expirar el comité anterior. Validar firma y líder antes de ejecutar. QC 2-chain en sync y en snapshots. Verificar en memoria antes de escribir a disco. |
| **3 — Red/RPC/claves** | Handshake autenticado ligado al transcript y a la pertenencia al comité. Gossip solo después de validar. RPC en `127.0.0.1` con token. Claves cifradas en reposo, con ACL en Windows. Reemplazar los `.lock().unwrap()`. |
| **4 — Distribuible** | Build reproducible (`--locked`, imágenes fijadas por digest) para Windows, Linux y macOS. `SHA256SUMS` firmado (minisign/cosign) y Authenticode. Génesis/comité multi-operador real. `rots.conf` con peers de semilla. Scripts `.bat`/`.sh` con comillas y `cd /d "%~dp0"`. Manuales coherentes (4 s, 2026-2050, un solo dominio). |
| **5 — Externa** | Auditoría independiente del AIR/Poseidon2 y de los contratos (con Timelock + multisig) antes de mover fondos reales. |
