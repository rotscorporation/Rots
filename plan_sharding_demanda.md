# Plan de Implementación: Sharding Dinámico a Demanda con *Lazy Shards* para ROTS

Este plan define cómo preparar e implementar en **100 % Rust** el **Sharding Dinámico a Demanda (*On-Demand Elastic Sharding*)** sobre la arquitectura actual de ROTS (`Plonky3 KoalaBear` + `leanSig` + `CompactBatchTx` + bloques de **4 MiB cada 10 segundos** compatibles con Tor/I2P).

> **Principio rector:** la red nace en modo **`Monolithic` ($S = 1$)** con **complejidad 0 de sharding**, pero con las estructuras de datos y cabeceras ya preparadas desde el inicio para escalar horizontalmente de forma automática (sin *hard-forks* traumáticos) únicamente cuando haya congestión real y suficientes validadores BFT.

---

## Mapa de Estados del Sharding Elástico (Split + Lazy/Idle, sin Merge destructivo)

```mermaid
stateDiagram-v2
    [*] --> Monolithic: Génesis (S = 1, overhead = 0)
    Monolithic --> Splitting: Congestión sostenida (>=85% bytes o >=85% STARK TXs por 16 bloques)\nY validadores >= 2*S * MIN_VALS
    Splitting --> ActiveShards: En frontera de época (tras >=16 bloques de warmup)
    ActiveShards --> Splitting: Nueva congestión sostenida (S -> 2S)\nY validadores >= 2*S * MIN_VALS
    ActiveShards --> IdleShard: Shard s con ocupación <=15% durante 32 bloques\n(pasa a modo dormido sin destruir estado)
    IdleShard --> ActiveShards: Llegan TXs o recibos cross-shard para shard s\n(despertar inmediato en el siguiente bloque)
```

---

## Decisiones de Diseño Clave (Versión Revisada)

1. **Disparador Dual Determinista (Bytes + CPU del Prover):**
   - Cada bloque finalizado $h$ calcula dos ocupaciones enteras (en puntos básicos `0..=10_000`, cero aritmética flotante):
     - $u^{\text{bytes}}_h = \left\lfloor \frac{(W^{\text{tx}}_h + |\text{batch\_sig\_proof}|) \cdot 10\,000}{\text{4 MiB}} \right\rfloor$
     - $u^{\text{tx}}_h = \left\lfloor \frac{\text{stark\_tx\_count}_h \cdot 10\,000}{\text{MAX\_STARK\_TXS\_PER\_BLOCK}} \right\rfloor$ (con `MAX_STARK_TXS_PER_BLOCK = 6_000` para bloques de 10 s en hardware estándar).
   - Ocupación efectiva: $u_h = \max(u^{\text{bytes}}_h,\ u^{\text{tx}}_h)$, suavizada con EMA entera $\text{ema}_h = \lfloor (7 \cdot \text{ema}_{h-1} + u_h) / 8 \rfloor$.
   - **Por qué dual:** con `CompactBatchTx` (22 B/TX), 6.000 TXs ocupan solo ~130 KB (~3 % de 4 MiB) pero consumen ~4,8 s de CPU del prover `Plonky3`. Sin el disparador por conteo STARK, la red se saturaría por CPU sin abrir nunca un nuevo shard.
2. **Shards Dormidos (*Lazy / Idle Shards*) en lugar de *Merge* destructivo:**
   - **No se fusionan ni reescriben bases de datos en disco (`rots-storage`)** al bajar el tráfico, evitando bugs de drenaje de recibos, picos de I/O y timeouts en Tor/I2P.
   - Si un shard $s \ge 1$ registra ocupación $\le 15\%$ durante `K_IDLE = 32` bloques consecutivos y no tiene recibos pendientes, pasa a estado `ShardActivity::Idle`:
     - En estado `Idle`, el shard **no produce bloques llenos ni ejecuta `Plonky3`**: solo emite un *heartbeat* mínimo (~200 bytes) cada época (o se omite en `Shard 0`), con costo de CPU, RAM y ancho de banda prácticamente nulo.
     - En cuanto aparecen TXs en la mempool o un `CrossShardReceipt` destinado a $s$, el líder de $s$ produce un bloque normal y el shard despierta automáticamente a `ShardActivity::Active` en la siguiente ronda.
3. **Particionamiento Determinista sin Colisiones desde el Día 1:**
   - Partición por bits menos significativos de la dirección: `shard_of(addr, S) = addr[0] & (S - 1)` (con $S = 2^k$). Todos los UTXOs y el cambio de una misma dirección viven siempre en el mismo shard.
   - **`AccountId(u64)` con namespace de shard en los 8 bits altos:** `((origin_shard_id as u64) << 56) | local_seq_u56`. En modo `Monolithic` (`origin_shard_id = 0`), es 100 % idéntico al formato actual (`0, 1, 2, ...`).
   - **`CompactInputRef` v2:** añade `shard_id: u8` (8 B solo cuando `active_shards > 1`; 7 B en `Monolithic`).
   - **Privacidad intacta:** el 100 % de las transacciones confidenciales (`CommitmentTree` y `NullifierSet`) permanecen exclusivamente en **Shard 0 (Beacon + Privacy Shard)** para no fragmentar el conjunto de anonimato.
4. **Cross-Shard Asíncrono (*Burn-and-Mint* con Recibos, sin 2PC):**
   - Todas las entradas de una TX deben pertenecer al mismo shard origen $s_A$; las salidas hacia $s_B \neq s_A$ emiten un `CrossShardReceipt` comprometido en `outgoing_receipts_root`.
   - Tras finalidad BFT 2-chain, el resumen del bloque de $s_A$ (`ShardHeaderAnchor` con `StarkQcProof`) se ancla en Shard 0, y $s_B$ acredita el UTXO verificando la inclusión Merkle (o STARK batch en Plonky3) y marcando `receipt_id` en `consumed_receipts`.
5. **Seguridad BFT Estricta (Anti-Single-Shard Takeover):**
   - Guardrail duro de protocolo: un Split $S \to 2S$ **solo puede ejecutarse** si `eligible_validators >= (2 * S) * MIN_VALIDATORS_PER_SHARD` (`MIN_VALIDATORS_PER_SHARD = 64` en mainnet; configurable en testnet).
   - Asignación aleatoria e impredecible por época reutilizando `RandomBeacon::compute_epoch_seed_checked` + sorteo **A-Res Q60** en `rots-staking`, con slashing global unificado en Shard 0.

---

## Capacidad Real Esperada (Bloques de 4 MiB / 10 s sobre Tor/I2P)

| Escenario | Shards activos ($S$) | TX/bloque reales (CPU doméstico `Plonky3`) | TPS reales en PC | Techo físico 4 MiB (`CompactBatchTx`) |
| :--- | :---: | :---: | :---: | :---: |
| **Operación normal (`Monolithic`)** | 1 | 4.000 – 6.000 TX | **400 – 600 TPS** | 41.000 – 162.700 TX/blk |
| **Congestión moderada (Split 1)** | 2 | 8.000 – 11.000 TX | **800 – 1.100 TPS** | 82.000 – 325.000 TX/blk |
| **Alta demanda (Split 2)** | 4 | 15.000 – 20.000 TX | **1.500 – 2.000 TPS** | 164.000 – 650.000 TX/blk |
| **Demanda masiva (Split 3)** | 8 | 28.000 – 38.000 TX | **2.800 – 3.800 TPS** | 328.000 – 1.300.000 TX/blk |

*(En nodos prover dedicados con mayor CPU, cada shard escala hasta el techo físico de 4 MiB.)*

---

## Plan de Implementación por Fases

### Fase 1 — Cimientos "Ready-for-Sharding" (Recomendada antes de lanzar mainnet)
Deja el formato binario, el `state_root` y el rendimiento de memoria preparados desde el bloque Génesis, manteniendo la red en `Monolithic` ($S = 1$) con 0 overhead:
1. **Crear [shard.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-types/src/shard.rs):**
   - `ShardId(u16)`, `ShardPhase` (`Monolithic`, `Splitting`, `Sharded`), `ShardActivity` (`Active`, `Idle`), `ShardControlState` (con disparador dual `ema_occupancy_bps` de bytes + STARK TXs), `ShardHeaderAnchor` y `CrossShardReceipt`.
2. **Actualizar [account_index.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/account_index.rs) y [compact.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-tx/src/compact.rs):**
   - Namespace de 8 bits altos en `AccountId(u64)` (`(origin_shard << 56) | local_seq_u56`) — retrocompatible con `origin_shard = 0`.
   - Soporte opcional de `shard_id: u8` en `CompactInputRef` cuando $S > 1$.
3. **Crear [shard_partition.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/shard_partition.rs) y actualizar [set.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/set.rs) / [block_applicator.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/block_applicator.rs):**
   - `shard_of_address(addr, S)`, `split_utxo_set(&UtxoSet, S)` determinista y registro `consumed_receipts: HashSet<Hash512>` comprometido en `state_root()`.
   - Emisión y acreditación atómica de `CrossShardReceipt`.
4. **Eliminar clonación de `UtxoSet` en [consensus_worker.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-node/src/cluster/consensus_worker.rs):**
   - Migrar `compute_speculative_full_state` de `utxo_set.clone()` a `UtxoOverlay` ([overlay.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/overlay.rs)), eliminando el principal cuello de botella en RAM tanto en 1 shard como en multi-shard.

### Fase 2 — Subcomités Aleatorios y Orquestación Dinámica de Shards (Active / Idle)
1. **Actualizar [election.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-staking/src/election.rs):**
   - `assign_shard_committees(candidates, epoch_seed, active_shards, min_per_shard)` usando el sorteo determinista A-Res Q60 + balanceo de peso entre shards.
2. **Actualizar [engine.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-bft/src/engine.rs) y [header.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-types/src/header.rs):**
   - Parametrizar `BftEngine` con `shard_id: ShardId` e incluir `shard_id` en el dominio de firma de `Vote`, `BlockHeader` y `Transaction::sighash` (prevención absoluta de *cross-shard replay*).
   - Campos opcionales en bloque para `shard_anchors: Vec<ShardHeaderAnchor>` e `incoming_receipts: Vec<CrossShardReceipt>`.
3. **Crear [shard_manager.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-node/src/cluster/shard_manager.rs):**
   - Instancia dinámicamente `BftEngine` + `PacemakerLoop` para shards $1..S-1$ al dispararse `Splitting`.
   - Gestiona transiciones `Active ↔ Idle` (modo dormido sin destruir estado cuando baja el tráfico, despertar instantáneo al recibir TXs o recibos).
   - Actualiza `ShardControlState` determinísticamente en cada bloque de Shard 0.

### Fase 3 — Aislamiento P2P por `topic: u8` (Tor/I2P) y Almacenamiento Prefijado
1. **Actualizar [types.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-network/src/message/types.rs) y [gossip/engine.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-network/src/gossip/engine.rs):**
   - Usar el campo `topic: u8` ya existente en `IHave`/`IWant` (`0` = Beacon/Global, `1..S-1` = shards) + suscripción `SubscribeTopics` para que cada nodo Tor/I2P solo descargue `Shard 0 + su shard asignado`.
2. **Actualizar `crates/rots-storage/src/`:**
   - Prefijar claves de bloques, QCs y UTXOs con `shard_id: u16` (con `0` como prefijo por defecto para retrocompatibilidad).

### Fase 4 — Aceleración STARK de Recibos y QCs Cross-Shard (`Plonky3`)
1. **Crear [receipt_air.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-crypto-zk/src/stark/receipt_air.rs):**
   - Circuito AIR sobre `Plonky3 KoalaBear` ($\mathbb{F}_{p^4}$) para probar en lote la inclusión Merkle de cientos de `CrossShardReceipt` en una sola prueba compacta.
2. **Actualizar [qc.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-types/src/qc.rs):**
   - Usar `into_stark_aggregated` por defecto al generar `ShardHeaderAnchor` para mantener el tamaño de anclaje en Shard 0 mínimo sobre Tor/I2P.

---

## Verificación por Fase
- **Fase 1:** tests unitarios de `ShardControlState` (disparador dual bytes + STARK TXs), `split_utxo_set` sin colisiones de `AccountId`/`CompactInputRef`, roundtrip `CrossShardReceipt` y equivalencia de `UtxoOverlay` vs `UtxoSet`.
- **Fase 2:** test multi-shard en memoria: red arranca en `Monolithic` ($S=1$) → inyección de congestión dispara `Splitting` → $S=2$ procesa pagos intra-shard y cross-shard con conservación exacta del suministro → calma sostenida pasa Shard 1 a `Idle` → nueva TX despierta Shard 1 automáticamente.
- **Fase 3 y 4:** tests de aislamiento de gossip por `topic: u8` y prueba/verificación STARK de lote de recibos en `Plonky3KoalaBearBackend`.
