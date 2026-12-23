# Plan de Implementación: Escalabilidad Post-Cuántica de ROTS (Puntos 1, 2, 3 y 4)

Este plan detalla cómo implementar en **100 % Rust** las cuatro optimizaciones de escalabilidad investigadas (inspiradas en **Algorand**, **StarkWare `Stwo`**, **Polygon `Plonky3`** y **Ethereum `leanSig`**), preservando la seguridad post-cuántica y el límite de bloque de **4 MiB cada 10 segundos** (compatible con Tor e I2P).

---

## Mapa de Impacto Esperado (Bloques de 4 MiB / 10 s)

```mermaid
flowchart LR
    P0["Estado actual<br/>~56 TPS (Híbrido)<br/>~12 TPS (STARK CPU)"] --> P1["1. Falcon-1024 rápido<br/>~130-250 TPS en capa base<br/>(sin costo de prover)"]
    P1 --> P2["2. NTT paralela + SIMD<br/>y backend Plonky3 (31b)<br/>~150-300 TPS STARK en PC"]
    P2 --> P3["3. leanSig (Target-Sum)<br/>2x-3x menos hashes/firma<br/>~300-600 TPS STARK en PC"]
    P3 --> P4["4. Compresión TX por ID<br/>247 B -> ~75 B/TX<br/>Techo: ~3.000-3.500 TPS"]
```

---

## Pilar 1 — Perfil de Pagos Rápidos con Falcon-1024 (inspirado en Algorand)

> **Nivel de seguridad:** 100 % post-cuántico **NIST Nivel 5** (FN-DSA / FIPS 206). Mantiene el esquema **Híbrido Dual (ML-DSA-87 + Falcon-1024)** para bóvedas, staking y cuentas de alto valor.

### Estado actual en el repo
- [scheme.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-crypto-pqc/src/scheme.rs#L15-L115) ya implementa y verifica `PqcScheme::Falcon1024` (clave pública ~1.793 B, firma ~1.280 B).

### Cambios a implementar
1. **`crates/rots-wallet` y `crates/rots-node/src/cli/`:**
   - Exponer el esquema `falcon` (junto a `hybrid` y `xmss`) al crear billeteras en [app_menu.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-node/src/cli/app_menu.rs) y [wallet_cmd.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-node/src/cli/wallet_cmd.rs), etiquetando claramente:
     - `hybrid`: Bóveda / Máxima redundancia (ML-DSA-87 + Falcon-1024).
     - `falcon`: Pagos rápidos sin estado (~3 KB/TX, 100 % NIST Nivel 5).
     - `xmss`: Pagos agregables por STARK (~247 B/TX en bloque).
2. **Deduplicación de clave pública a nivel de bloque (`crates/rots-storage/src/codec.rs`):**
   - Si un mismo emisor aparece en varias TXs dentro del mismo bloque, emitir su `public_key` una sola vez en una tabla de claves del bloque y referenciarla por índice (`u16`), reduciendo las TXs repetidas de Falcon-1024 a **~1,4 KB/TX**.

### Verificación
- Test unitario de creación, firma y verificación de TXs `Falcon1024` en `rots-wallet` + `rots-utxo`.
- Benchmark de capacidad de bloque de 4 MiB con TXs `Falcon1024` (objetivo: **~1.300–2.500 TXs/bloque = 130–250 TPS**).

---

## Pilar 2 — Aceleración del Prover STARK (NTT Paralela + SIMD + Backend 31-bit)

> **Nivel de seguridad:** 100 % post-cuántico (≥ 100–128 bits en extensión $\mathbb{F}_{p^2}$ o $\mathbb{F}_{p^4}$).

### Etapa 2A — Optimización inmediata del motor propio (`crates/rots-crypto-zk`)
1. **NTT paralela en [goldilocks.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-crypto-zk/src/stark/goldilocks.rs):**
   - Paralelizar `ntt` y `ntt_ext2` (usados por `interpolate_domain`, `evaluate_coset_base`, `interpolate_coset_ext2` y `evaluate_coset_ext2`) mediante `std::thread::scope` en las capas superiores de mariposas Cooley-Tukey cuando `len >= 8.192`.
   - Precalcular y cachear tablas de raíces de la unidad (*twiddle factors*) en `OnceLock` en vez de recalcular potencias en cada bloque.
2. **Compilación SIMD nativa (`.cargo/config.toml`):**
   - Habilitar perfil de compilación optimizado con `target-cpu=native` (aprovecha AVX2/AVX-512 en x86_64 y NEON en ARM64) para el prover local, manteniendo compilación portable para los binarios de `distribuible/`.
3. **Objetivo medible de Etapa 2A en tu Core Ultra 9 285H:** pasar de `128 TXs en 7,6 s` a **~256–384 TXs en ~4–5 s**.

### Etapa 2B — Backend opcional de 31 bits (`Plonky3` sobre `KoalaBear` / `M31`)
1. **Nuevo feature `plonky3-prover` en `crates/rots-crypto-zk/Cargo.toml`:**
   - Definir un trait `BatchSigProverBackend` con dos implementaciones:
     - `NativeGoldilocksBackend` (cero dependencias externas, portable y compatible con `wasm32`).
     - `Plonky3KoalaBearBackend` (31-bit con AVX2/AVX-512 vectorizado, orientado a nodos prover dedicados y CPUs modernas).
   - Evaluar el mismo circuito `BatchSigAir` sobre `KoalaBear` (con extensión cuártica $\mathbb{F}_{p^4}$ de 124 bits).
2. **Objetivo medible de Etapa 2B:** **~1.000–2.500 firmas XMSS probadas en < 4 segundos** en tu CPU.

### Verificación
- Tests de equivalencia exacta entre `ntt` / `ntt_ext2` secuencial y paralela.
- Benchmark comparativo `--release` antes/después sobre `64, 128, 256, 512` firmas XMSS.

---

## Pilar 3 — Optimización `leanSig` (Winternitz *Target-Sum* sobre Poseidon2)

> **Nivel de seguridad:** 100 % post-cuántico hash-based (≥ 128 bits), basado en el diseño de **Ethereum Lean Consensus**.

### Problema que resuelve
Hoy [xmss/mod.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-crypto-zk/src/xmss/mod.rs) usa Winternitz clásico ($w = 16$, 67 cadenas) que requiere **~550 permutaciones Poseidon2 por firma** (promedio 7,5 pasos × 67 + 35 L-tree + 12 Merkle).

### Cambios a implementar
1. **Winternitz con *Target-Sum* (en [xmss/mod.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-crypto-zk/src/xmss/mod.rs)):**
   - Reemplazar las 3 cadenas de checksum por un **grinding ligero de nonce en el firmante** (`msg_nonce: u32`) tal que la suma exacta de los dígitos del mensaje cumpla $\sum m_i = S_{\text{target}}$ (por ejemplo, con $w = 8$ o $w = 16$ ajustado para que el número total de pasos restantes de verificación sea **fijo y mínimo**, ~180–240 permutaciones totales por firma).
   - **Beneficio doble:**
     1. Reduce **2×–2,5×** el número de permutaciones Poseidon2 por firma dentro de `BatchSigAir` (entran el doble/triple de firmas en el mismo tiempo de prover).
     2. Hace el **horario (schedule) del circuito constante por firma**, eliminando la variabilidad de longitud según el mensaje y simplificando la paralelización de la traza!
2. **Actualizar `BatchSigAir` ([batch_sig_air.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-crypto-zk/src/stark/batch_sig_air.rs)):**
   - Adaptar `BatchSchedule` para el formato *target-sum* con `msg_nonce` absorbido en `absorb_public_inputs`.

### Verificación
- Verificar matemáticamente que el espacio de combinaciones válidas con suma fija $S_{\text{target}}$ mantiene ≥ 128 bits de entropía post-cuántica.
- Tests unitarios y adversariales (rechazo de firma si $\sum m_i \neq S_{\text{target}}$, rechazo de `msg_nonce` alterado) + medición de tiempo de firma en billetera (< 5 ms).

---

## Pilar 4 — Compresión de Transacciones en Bloque por Índice Numérico (`247 B` → `~75 B/TX`)

> **Nivel de seguridad:** 100 % intacto (es codificación determinista de referencias de estado; el `tx_id` y el `sighash` siguen comprometiendo los valores canónicos).

### Problema que resuelve
Actualmente cada TX `Poseidon2-XMSS` sin firma ocupa **247 bytes** en el bloque porque repite:
- `OutPoint`: `Hash512` (64 B) + `u32` (4 B) = 68 B.
- `public_key`: 49 B.
- `recipient_pubkey_hash`: `Hash512` (64 B).

### Cambios a implementar
1. **Registro determinista de índices de cuenta/clave (`crates/rots-utxo/src/account_index.rs`):**
   - Asignar un `AccountId(u64)` secuencial y determinista (ordenado por altura y posición en bloque) a cada nueva dirección/clave pública `Poseidon2-XMSS` que recibe fondos, comprometido en el `state_root`.
   - Asignar un `UtxoId(u64)` secuencial a cada salida UTXO creada (o usar `(block_height: u32, tx_idx: u16, out_idx: u8)` = **7 bytes** en lugar de 68 bytes!).
2. **Formato compacto de bloque agregado (`CompactBatchTx` en `crates/rots-tx` y `crates/rots-storage/src/codec.rs`):**
   - Para transacciones dentro del lote STARK, serializar en bloque:
     - `input_ref`: `(height: u32, tx_idx: u16, out_idx: u8)` = **7 B** (en vez de 68 B).
     - `sender_account_id`: `u64` (varint: **2–8 B**, resuelve la `XmssPublicKey` de 49 B desde el estado).
     - `leaf_index`: `u32` (varint: **1–4 B**).
     - `recipient_account_id` (o hash completo si es cuenta nueva): **4–8 B** (en vez de 64 B).
     - `amount` + `fee`: varint **8–16 B**.
     - **Total por TX en bloque: ~55 a 85 bytes** (reducción de **3×–4×** adicional sobre los 247 B actuales).
3. **Resolución al validar bloque (`crates/rots-utxo/src/block_applicator.rs`):**
   - Antes de verificar `BatchSigAir::verify`, el nodo resuelve `sender_account_id` → `XmssPublicKey` y `input_ref` → `OutPoint` canónico, reconstruyendo el `sighash` exacto.

### Verificación
- Test de roundtrip `CompactBatchTx` ↔ `Transaction` completa verificando idéntico `state_root` en 2 nodos.
- Benchmark de bloque de 4 MiB lleno con `CompactBatchTx`: confirmar techo de **~30.000–35.000 TXs/bloque (~3.000–3.500 TPS a 10 s/bloque)**.

---

## Orden Recomendado de Ejecución

1. **Etapa 2A (NTT paralela + twiddles cacheados + SIMD):** Menor riesgo, acelera inmediatamente todo tu STARK actual 3×–5× sin cambiar protocolos ni dependencias.
2. **Pilar 3 (`leanSig` Target-Sum):** Duplica/triplica firmas por bloque en el mismo CPU y deja el formato XMSS definitivo antes de mainnet.
3. **Pilar 1 (Perfil `Falcon-1024` + deduplicación de `pk`):** Da 130–250 TPS inmediatos sin prover STARK.
4. **Pilar 4 (Compresión por índice `~75 B/TX`) y Etapa 2B (`Plonky3` opcional):** Lleva el techo L1 a **~3.000–3.500 TPS** dentro de 4 MiB sobre Tor/I2P.

---

### Confirmación
¿Aprobamos este plan y arrancamos por la **Etapa 2A (NTT paralela + caché de raíces + optimización SIMD)** seguida del **Pilar 3 (`leanSig`)**, o prefieres empezar por otro pilar primero?
