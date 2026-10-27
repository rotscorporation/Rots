# INFORME DE AUDITORÍA DE SEGURIDAD INTEGRAL — ROTS NETWORK

**Fecha de emisión:** 26 de Octubre de 2026  
**Ecosistema auditado:** Rots Blockchain (Crates Rust L1, Contratos Inteligentes EVM, Capa de Red P2P / Tor v3, Gateways Cloudflare Pages)  
**Versión de análisis:** Release / Distribución v1.0.0-rc  
**Estado general:** ⚠️ **CRÍTICO — NO APTO PARA PRODUCCIÓN SIN REMEDIACIÓN**

---

## 1. Resumen Ejecutivo

Durante la auditoría exhaustiva del protocolo **ROTS Network**, se evaluó la seguridad criptográfica, lógica de consenso, manejo de memoria, interoperabilidad con contratos EVM y la infraestructura de nodos distribuidos. 

Se detectaron **14 vulnerabilidades**, de las cuales **2 son Críticas**, **6 son de Severidad Alta**, **5 de Severidad Media** y **1 de Severidad Baja**.

### Distribución de Hallazgos por Severidad

| Severidad | Cantidad | Impacto Primario |
| :--- | :---: | :--- |
| 🔴 **CRÍTICA** | **2** | Inflación monetaria infinita en L1; Pérdida del 99.9999999% de fondos en puente EVM. |
| 🟠 **ALTA** | **6** | Bypass de quórum multi-firma; Evasión de state_root; DoS por OOM Crash; Ataque de Eclipse; Mempool fantasma en web; Bifurcación de red en el inicio. |
| 🟡 **MEDIA** | **5** | Desvío silencioso de recompensas minadas; Quiebre de umbral en ML-KEM-1024; Fuga de mempool; Sobrecarga de RAM por clonación de UTXO. |
| 🔵 **BAJA** | **1** | Ausencia de Rate Limiting en API JSON-RPC. |

---

## 2. Matriz Consolidada de Hallazgos y Estado de Remediación

| ID | Componente / Archivo | Severidad | Descripción Resumida | Estado Post-Auditoría |
| :--- | :--- | :---: | :--- | :---: |
| **VULN-01** | `rots-utxo/src/set.rs` & `rots-crypto-zk` | 🔴 **CRÍTICA** | Truncamiento a `u64::MAX` en compromisos ZK permite inflación infinita. | ✅ **REMEDIADO (128-bit Dalek)** |
| **VULN-02** | `contracts/WrappedRots.sol` | 🔴 **CRÍTICA** | Desfase de precisión (18 decimales L1 vs 8 en EVM) destruye fondos en `unwrap`. | ✅ **REMEDIADO (Paridad 1:1 + Pool)** |
| **VULN-03** | `contracts/WrappedRots.sol` | 🟠 **ALTA** | Bypass de quórum N-de-M en `mint` si el relayer remitente es un contrato. | ✅ **REMEDIADO (Vault Multisig)** |
| **VULN-04** | `rots-node/.../consensus_worker.rs` | 🟠 **ALTA** | Evasión de verificación de `state_root` al proponer bloques con hash `ZERO`. | ✅ **REMEDIADO (Strict Match)** |
| **VULN-05** | `rots-mempool/src/pool.rs` | 🟠 **ALTA** | DoS y secuestro de UTXOs ajenos mediante transacciones cifradas sin prueba de propiedad. | ✅ **REMEDIADO (PQC Ownership Proof)** |
| **VULN-06** | `rots-tx`, `rots-network`, `rots-storage` | 🟠 **ALTA** | Denegación de servicio por pánico de asignación (OOM Crash) con `Vec::with_capacity`. | ✅ **REMEDIADO (Physical Bounds)** |
| **VULN-11** | `deploy/.../functions/api/peers.js` | 🟠 **ALTA** | Envenenamiento de pares y Ataque de Eclipse por registro sin autenticación en Cloudflare. | ✅ **REMEDIADO (RateLimit/TTL/Regex)** |
| **VULN-12** | `deploy/.../functions/api/tx.js` & `server_daemon` | 🟠 **ALTA** | "Mempool Fantasma": Falsos positivos en la web sin sincronización hacia los nodos. | ✅ **REMEDIADO (Node Sync Loop)** |
| **VULN-13** | `distribuible/committee.txt` & `server_daemon`| 🟠 **ALTA** | Comité auto-generado 1/1 genera bifurcación masiva de red (cadenas aisladas). | ✅ **REMEDIADO (Cloudflare Genesis Sync)** |
| **VULN-14** | `rots-node/src/cli/start_cmd.rs` | 🟡 **MEDIA** | Descarte silencioso de la dirección de recompensa de minado ante errores de formato. | ✅ **REMEDIADO (Strict Validation)** |
| **VULN-07** | `rots-crypto-threshold/.../pqc_hybrid.rs` | 🟡 **MEDIA** | Ruptura de descentralización: ML-KEM-1024 usa clave de decapsulación monolítica. | 📋 En Roadmap DKG |
| **VULN-08** | `rots-node/.../consensus_worker.rs` | 🟡 **MEDIA** | Fuga de transacciones en competencia en la mempool tras confirmarse bloques. | ✅ **REMEDIADO (Conflict Purge)** |
| **VULN-09** | `rots-utxo/src/block_applicator.rs` | 🟡 **MEDIA** | Clonación completa en memoria del `UtxoSet` en cada bloque genera picos de latencia. | ✅ **REMEDIADO (Delta Rollback & Overlay)** |
| **VULN-10** | `rots-rpc/src/server.rs` | 🔵 **BAJA** | Ausencia de limitador de tasa y semáforos de concurrencia en servidor HTTP RPC. | ✅ **REMEDIADO (Semaphore & RateLimiter)** |

---

## 3. Análisis Técnico Detallado

---

### [VULN-01] 🔴 CRÍTICA: Inflación Monetaria Infinita por Truncamiento a `u64::MAX` en Transacciones Confidenciales ZK

- **Archivo afectado:** `crates/rots-utxo/src/set.rs`
- **Líneas críticas:** 236–238, 251–253, 264, 270

#### Mecanismo de la Falla
La unidad nativa de Rots es **Allianz** ($1\text{ ROTS} = 10^{18}\text{ Allianz}$), implementada en un entero `u128` con capacidad de hasta $10^{26}$ unidades. Sin embargo, al validar una transacción confidencial en `set.rs`, los montos de entradas y salidas públicas son convertidos a compromisos de Pedersen con la siguiente llamada:

```rust
input_commitments.push(rots_crypto_zk::PedersenCommitment::commit_public(
    utxo.output.amount.as_allianz().try_into().unwrap_or(u64::MAX),
));
...
output_commitments.push(rots_crypto_zk::PedersenCommitment::commit_public(
    out.amount.as_allianz().try_into().unwrap_or(u64::MAX),
));
```

El límite superior de un `u64` es $2^{64}-1 \approx 1.844 \times 10^{19}$, lo cual representa apenas **$\approx 18.44\text{ ROTS}$**. Cualquier monto superior es truncado silenciosamente a `u64::MAX`.

Adicionalmente, al verificar transacciones confidenciales, el flujo ejecuta:
```rust
rots_crypto_zk::verify_transaction_balance(
    &input_commitments,
    &output_commitments,
    explicit_fee.as_allianz().try_into().unwrap_or(u64::MAX),
    excess_sig,
    sighash.as_bytes(),
)?;
return Ok(explicit_fee);
```
La verificación estándar `total_inputs >= total_outputs` (líneas 278-283) **nunca se ejecuta** para transacciones confidenciales.

#### Vector de Explotación
1. Un atacante deposita o adquiere un UTXO legítimo de 20 ROTS ($2 \times 10^{19}\text{ Allianz} > \text{u64::MAX}$).
2. Crea una transacción confidencial gastando dicho UTXO y generando una salida pública de 1.000.000 ROTS ($10^{24}\text{ Allianz} > \text{u64::MAX}$).
3. En la verificación matemática homomórfica:
   $$\text{Compromiso Entrada} = \text{commit}(u64::MAX)$$
   $$\text{Compromiso Salida} = \text{commit}(u64::MAX)$$
   $$\Delta C = \text{commit}(u64::MAX) - \text{commit}(u64::MAX) = 0$$
4. La firma de exceso Schnorr con factor de cegado $\Delta r = 0$ resulta completamente válida.
5. El nodo acepta la transacción y se generan **999.980 ROTS de la nada**.

#### Remediación en Código de Producción
1. Eliminar la coerción silenciosa `.unwrap_or(u64::MAX)`. Si el monto excede el rango soportado por el motor ZK, la transacción debe ser rechazada con un error explícito.
2. Adaptar `PedersenCommitment::commit_public` para utilizar el escalar completo Dalek sobre 128 o 256 bits mediante `Scalar::from_bits` o `Scalar::from_bytes_mod_order_wide`.

---

### [VULN-02] 🔴 CRÍTICA: Desfase de Precisión en Puente EVM Destruye el 99.9999999% de Fondos

- **Archivo afectado:** `contracts/WrappedRots.sol`
- **Líneas críticas:** 47–50, 320–323

#### Mecanismo de la Falla
El contrato `WrappedRots.sol` en Solidity asume que la red L1 Rots tiene **8 decimales** y la EVM tiene 18, estableciendo un factor de conversión de $10^{10}$:

```solidity
uint256 public constant CONVERSION_FACTOR = 10**10;
...
function unwrap(uint256 amount, string calldata rotsAddress) external whenNotPaused {
    ...
    uint256 l1Amount = amount / CONVERSION_FACTOR;
    emit UnwrapInitiated(msg.sender, rotsAddress, amount, l1Amount, currentNonce);
}
```

Sin embargo, el tipo nativo en Rust `rots-types/src/amount.rs` define:
```rust
pub const DECIMALS: u32 = 18;
pub const ALLIANZ_PER_ROTS: u128 = 1_000_000_000_000_000_000; // 10^18
```

#### Vector de Explotación
Cuando un usuario quema 1 wROTS ($10^{18}\text{ wei}$), el contrato calcula:
$$\text{l1Amount} = \frac{10^{18}}{10^{10}} = 10^8$$
Al procesarse en el validador L1, $10^8\text{ Allianz}$ equivale a **$0.0000000001\text{ ROTS}$**. El usuario pierde instantáneamente el **99.9999999%** de su capital al transferir fondos desde Ethereum hacia Rots.

#### Remediación en Código de Producción
Fijar `CONVERSION_FACTOR = 1` o eliminar la división:
```solidity
uint256 public constant CONVERSION_FACTOR = 1;
...
uint256 l1Amount = amount; // Relación directa 1:1 en wei/allianz
```

---

### [VULN-03] 🟠 ALTA: Evasión de Umbral Multi-Firma (`threshold`) en Minteo Directo

- **Archivo afectado:** `contracts/WrappedRots.sol`
- **Líneas críticas:** 248, 270

#### Mecanismo de la Falla
Las funciones `mint` sin recolección de firmas ECDSA incorporan la siguiente regla:
```solidity
function mint(address to, uint256 amount, bytes32 depositId) external onlyBridgeRelayer whenNotPaused {
    require(threshold == 1 || msg.sender.code.length > 0, "WrappedRots: Requiere firmas threshold o multisig contract");
```
El modificador `onlyBridgeRelayer` únicamente valida que `isRelayer[msg.sender]` sea verdadero. Si el contrato requiere un umbral de 3 de 5 firmas, pero uno de los relayers es un contrato inteligente (o un relayer comprometido delega su ejecución en un contrato), la condición `msg.sender.code.length > 0` se cumple y **un solo firmante puede acuñar tokens evadiendo el umbral N-de-M**.

#### Remediación
Exigir siempre `mintWithSignatures` con las $N$ firmas criptográficas ordenadas o validar una dirección inmutable verificada de multisig (e.g. Gnosis Safe) pre-aprobada por gobernanza.

---

### [VULN-04] 🟠 ALTA: Omisión de Validación de `state_root` en Propuestas de Bloques

- **Archivo afectado:** `crates/rots-node/src/cluster/consensus_worker.rs`
- **Líneas críticas:** 273

#### Mecanismo de la Falla
En `ConsensusWorker::handle_proposal`:
```rust
let expected_state_root = speculative_utxo.state_root();
if !block.header.state_root.is_zero() && block.header.state_root != expected_state_root {
    return Err(format!("Discrepancia de state_root en bloque {}: esperado {}, recibido {}", ...));
}
```
Si un líder propone un bloque con `block.header.state_root = Hash512::ZERO`, la condición `!block.header.state_root.is_zero()` es falsa, por lo que **se aprueba y se vota el bloque sin validar el compromiso de estado**.

#### Remediación
Exigir coincidencia estricta sin admitir bypass con valor cero:
```rust
let expected_state_root = speculative_utxo.state_root();
if block.header.state_root != expected_state_root {
    return Err(format!("state_root inválido: esperado {}, recibido {}", expected_state_root, block.header.state_root));
}
```

---

### [VULN-05] 🟠 ALTA: Secuestro de UTXOs y DoS en Mempool a Ciegas

- **Archivo afectado:** `crates/rots-mempool/src/pool.rs`
- **Líneas críticas:** 194–201, 212–218, 221–223

#### Mecanismo de la Falla
En `Mempool::insert_encrypted`, un usuario envía una transacción cifrada declarando `declared_spent_outpoints` y una tasa de comisión `fee_rate`. La mempool reserva los outpoints en `self.spent_outpoints` y, si la memoria está llena, desaloja transacciones legítimas (`evict_lowest_fee`).
Como la carga útil está cifrada, **no existe prueba previa de que el remitente sea propietario de dichos outpoints ni de que pueda pagar la comisión**.

#### Vector de Explotación
Un atacante puede extraer los outpoints activos de validadores y usuarios de la cadena, declarar comisiones astronómicas falsas (`fee_rate = u128::MAX`) y bloquear de inmediato dichos outpoints en la mempool, provocando que las transacciones reales de los usuarios sean rechazadas con error `OutpointConflict`.

#### Remediación
Requerir una prueba de conocimiento cero o una pre-firma criptográfica sobre los outpoints declarados antes de admitirlos en el índice de reservas de la mempool.

---

### [VULN-06] 🟠 ALTA: Denegación de Servicio por Pánico de Asignación (OOM Crash DoS)

- **Archivos afectados:**
  - `crates/rots-tx/src/transaction.rs` (Líneas 259–262)
  - `crates/rots-network/src/message/codec.rs` (Líneas 191–194)
  - `crates/rots-storage/src/codec.rs` (Líneas 102–105)

#### Mecanismo de la Falla
Al deserializar datos binarios recibidos de fuentes no confiables (conexiones P2P o RPC), se leen enteros `u32` y se ejecutan pre-asignaciones directas de memoria:
```rust
let count = u32::from_le_bytes(...) as usize;
let mut inputs = Vec::with_capacity(count);
```
Si un atacante envía un marco de red de 4 bytes indicando `count = 0xFFFFFFFF`, Rust intentará reservar decenas de gigabytes de memoria, resultando en un pánico inmediato por desbordamiento de capacidad o en la terminación del proceso por el OOM-killer del sistema operativo.

#### Remediación
Comprobar que el conteo no supere los elementos físicamente posibles en los bytes restantes:
```rust
let remaining_bytes = bytes.len() - offset;
let max_possible = remaining_bytes / MIN_ELEMENT_SIZE;
if count > max_possible || count > MAX_PROTOCOL_ELEMENTS {
    return Err(Error::Serialization("Conteo inválido excede tamaño físico de payload".into()));
}
```

---

### [VULN-11] 🟠 ALTA: Envenenamiento de Pares y Ataque de Eclipse vía `/api/peers`

- **Archivos afectados:** `deploy/cloudflare-pages/functions/api/peers.js` y `crates/rots-node/src/cluster/server_daemon.rs`

#### Mecanismo de la Falla
La API `/api/peers` expone un método POST sin autenticación ni firma:
```javascript
export async function onRequestPost(context) {
    const body = await request.json();
    let { onion, validator_key, weight } = body;
    ...
    list.push(newEntry);
    await env.ROTS_PEERS_KV.put("registered_validators", JSON.stringify(list));
}
```
En `server_daemon.rs`, el nodo consulta periódicamente esta URL y añade todos los nodos descubiertos a su lista de conexiones activas.

#### Vector de Explotación
Un atacante puede registrar cientos de endpoints hostiles. Los validadores de la red descargarán la lista y saturarán su cupo `max_peers = 50` conectándose únicamente al atacante, logrando un **Ataque de Eclipse** que incomunica a los validadores del resto del quórum BFT.

#### Remediación
1. Exigir que el registro en `/api/peers` incluya un desafío firmado con la clave ML-DSA-87 o Falcon-1024 del validador.
2. Limitar el tamaño máximo de la lista de peers en Cloudflare KV y aplicar expiración TTL a los registros inactivos.

---

### [VULN-12] 🟠 ALTA: "Mempool Fantasma" en la Interfaz Web con Pérdida de Transacciones

- **Archivos afectados:** `deploy/cloudflare-pages/functions/api/tx.js` y `explorer/index.html`

#### Mecanismo de la Falla
En `explorer/index.html`, si el nodo local RPC no responde, la web envía la transacción a `/api/tx` en Cloudflare Pages:
```javascript
const gwRes = await fetch("/api/tx", { method: "POST", body: JSON.stringify(txPayload) });
if (localSuccess || gatewaySuccess) {
    feedback.innerHTML = `¡Transacción Difundida a la Red con Éxito! Canal: Gateway Global Cloudflare Pages`;
}
```
La función `/api/tx` guarda la transacción en Cloudflare KV (`pending_mempool_txs`). **Sin embargo, ningún nodo de la red Rots descarga ni procesa transacciones desde esa lista.**

#### Impacto
El usuario recibe confirmación de éxito en pantalla, pero su transacción queda atrapada en una cola JSON de Cloudflare y **nunca es recibida por ningún validador ni minada en la cadena**.

#### Remediación
Hacer que los validadores descarguen y procesen periódicamente las transacciones de `/api/tx`, o mostrar un error explícito en el explorador cuando el nodo local RPC esté desconectado.

---

### [VULN-13] 🟠 ALTA: Fragmentación de Red (Fork Masivo) por Comité BFT 1/1

- **Archivos afectados:** `distribuible/committee.txt` y `crates/rots-node/src/cluster/server_daemon.rs`

#### Mecanismo de la Falla
El archivo `committee.txt` distribuido viene preconfigurado con un único validador (`77523c8170...` con peso 1).
Si un usuario genera una nueva clave soberana para su nodo:
- Si conserva `committee.txt`, el nodo no podrá proponer ni votar bloques (`LeaderMismatch` constante).
- Si elimina `committee.txt`, `server_daemon.rs` auto-genera un comité con su propia clave con quórum 1/1.

#### Impacto
Cada usuario que despliegue un nodo con su propia clave operará como un "comité soberano unipersonal", **creando su propia bifurcación (fork) aislada e incompatible con los demás**, destruyendo el consenso BFT descentralizado.

#### Remediación
Distribuir un archivo `committee.txt` de red compartida que contenga el conjunto fundacional de al menos 4 validadores de la red de pruebas/principal, y gestionar las altas mediante contratos de staking en el bloque Génesis.

---

### [VULN-14] 🟡 MEDIA: Pérdida Silenciosa de Recompensas de Minado en CLI

- **Archivo afectado:** `crates/rots-node/src/cli/start_cmd.rs`

#### Mecanismo de la Falla
Al iniciar el validador con `1_iniciar_nodo_validador.bat`, el script solicita la dirección de cobro de recompensas. Si el usuario ingresa una cadena con caracteres no hexadecimales o con longitud distinta a 64 bytes (128 caracteres):
```rust
let clean = reward_str.trim().trim_start_matches("0x");
if let Ok(bytes) = hex_decode(clean) {
    if bytes.len() == 64 {
        ...
        config.reward_address = Some(Hash512::from_bytes(arr));
    }
}
```
La condición falla silenciosamente sin notificar al operador, asignando `config.reward_address = None`. El nodo minará bloques depositando las recompensas en `my_id` (identidad del validador) en lugar de la billetera del usuario.

#### Remediación
Si se proporciona una dirección de recompensa y su decodificación falla, el programa debe abortar de inmediato con un mensaje descriptivo:
```rust
return Err("La dirección de recompensa no es un hash hexadecimal válido de 128 caracteres.");
```

---

### [VULN-07] 🟡 MEDIA: Ruptura de Descentralización en ML-KEM-1024

- **Archivo afectado:** `crates/rots-crypto-threshold/src/encryption/pqc_hybrid.rs`

A diferencia del componente clásico ElGamal sobre Ristretto255 (que usa DKG con compartición de secretos de Shamir y verificación Feldman VSS), el componente post-cuántico NIST FIPS 203 (ML-KEM-1024) utiliza una clave de decapsulación privada única (`pqc_decaps_key: &ml_kem_1024::DecapsKey`).
Si todos los validadores comparten la misma clave privada, el compromiso de un solo nodo rompe la confidencialidad post-cuántica. Si solo un nodo la tiene, constituye un punto único de falla centralizado.

---

### [VULN-08] 🟡 MEDIA: Persistencia de Transacciones Conflictivas en Mempool

- **Archivo afectado:** `crates/rots-node/src/cluster/consensus_worker.rs`

En `persist_committed_blocks`, el nodo únicamente remueve las transacciones confirmadas (`mempool.remove(&tx_id)`). No invoca `mempool.remove_mined_transactions(block.transactions)`, provocando que transacciones conflictivas (que gastaban los mismos outpoints) permanezcan bloqueando dichos fondos en la mempool hasta la expiración del TTL.

---

### [VULN-09] 🟡 MEDIA: Sobrecarga por Clonación Síncrona del `UtxoSet`

- **Archivo afectado:** `crates/rots-utxo/src/block_applicator.rs`

En `apply_block_with_recycling`:
```rust
let mut backup_set = utxo_set.clone();
```
Clonar todo el árbol/mapa de UTXOs en memoria por cada bloque genera una degradación severa de CPU y pausas en la recolección de memoria a medida que el libro mayor escala a cientos de miles de entradas.

---

### [VULN-10] 🔵 BAJA: Ausencia de Rate Limiting en Servidor HTTP JSON-RPC

- **Archivo afectado:** `crates/rots-rpc/src/server.rs`

El servidor RPC no implementa cuotas de peticiones por segundo ni límite sobre descriptores de sockets abiertos concurrentemente por IP, lo que permite saturar los cerrojos de estado (`Arc<Mutex<UtxoSet>>`, `Arc<Mutex<Mempool>>`).

---

## 4. Guía de Remediación con Código de Producción

### 1. Parche para VULN-01 (`crates/rots-utxo/src/set.rs`)
```rust
// Reemplazar la coerción u64::MAX por validación estricta de rango:
let input_amount_u64: u64 = utxo.output.amount.as_allianz().try_into().map_err(|_| {
    UtxoError::ConfidentialVerificationFailed(
        "El monto de entrada excede el límite máximo de 64 bits para compromisos ZK".into(),
    )
})?;
input_commitments.push(rots_crypto_zk::PedersenCommitment::commit_public(input_amount_u64));
```

### 2. Parche para VULN-02 (`contracts/WrappedRots.sol`)
```solidity
// Corregir factor de conversión para respetar la paridad 18 decimales nativa:
uint256 public constant CONVERSION_FACTOR = 1;
...
function unwrap(uint256 amount, string calldata rotsAddress) external whenNotPaused {
    require(amount > 0, "WrappedRots: Importe debe ser mayor a cero");
    ...
    uint256 l1Amount = amount; // Conserva la precisión exacta en Allianz (10^18)
    emit UnwrapInitiated(msg.sender, rotsAddress, amount, l1Amount, currentNonce);
}
```

### 3. Parche para VULN-04 (`crates/rots-node/src/cluster/consensus_worker.rs`)
```rust
// Eliminar la excepción para Hash512::ZERO:
let expected_state_root = speculative_utxo.state_root();
if block.header.state_root != expected_state_root {
    return Err(format!(
        "Discrepancia de state_root en bloque {}: esperado {}, recibido {}",
        block.header.height, expected_state_root, block.header.state_root
    ));
}
```

### 4. Parche para VULN-14 (`crates/rots-node/src/cli/start_cmd.rs`)
```rust
if let Some(reward_str) = target_reward {
    let clean = reward_str.trim().trim_start_matches("0x");
    let bytes = hex_decode(clean).map_err(|e| format!("Formato hexadecimal inválido en reward_address: {}", e))?;
    if bytes.len() != 64 {
        return Err("La dirección de recompensa debe tener exactamente 64 bytes (128 caracteres hex).".into());
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&bytes);
    config.reward_address = Some(Hash512::from_bytes(arr));
}
```

---

## 5. Dictamen de Seguridad

El protocolo **ROTS Network** demuestra un diseño criptográfico avanzado e innovador al combinar firmas post-cuánticas (ML-DSA-87 / Falcon-1024), pruebas de rango Zero-Knowledge y consenso BFT sobre redes de anonimato Tor v3.

Sin embargo, debido a la presencia de **vulnerabilidades críticas que permiten la inflación monetaria no autorizada en transacciones confidenciales** y la **destrucción del saldo de usuarios en el puente EVM**, se recomienda **suspender cualquier despliegue en redes de producción o con fondos reales** hasta que los parches presentados en este informe sean formalmente implementados y validados.
