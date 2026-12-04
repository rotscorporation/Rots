# Plan de Implementación Avanzado: Cierre Criptográfico Completo In-Circuit AIR (Zero-ECC)

Este documento detalla la arquitectura técnica para cerrar el **Punto 3** (vinculación algebraica completa entre compromisos confidenciales, pruebas de rango de 128 bits y conservación de balance **dentro** del circuito AIR STARK) en `crates/rots-crypto-zk`, manteniendo compatibilidad con bloques de 4 segundos y cero curvas elípticas.

---

## 1. Diagnóstico del Estado Actual

Actualmente, `crates/rots-crypto-zk` verifica:
1. Proximidad a código Reed-Solomon mediante FRI sobre `GoldilocksField` ($p = 2^{64} - 2^{32} + 1$) con árboles Merkle `BLAKE3-512`.
2. Identidad del polinomio cociente $Q(x) = C(x)/Z_H(x)$ en `src/stark/air.rs` para:
   - `RangeProof`: $b_i(b_i - 1) = 0$ y padding en cero.
   - `ExcessSignature`: frontera final de suma acumulada igual a `explicit_fee (mod p)`.
   - `StarkQcProof`: frontera final de peso acumulado igual a `total_weight`.

**Brecha a cerrar para Mainnet con valor económico real:**
- `PedersenCommitment` (`src/pedersen/commitment.rs`) usa `BLAKE3-512(value, blinding)`. Como `BLAKE3-512` no se ejecuta dentro del polinomio AIR, `RangeProof` y `ExcessSignature` vinculan el compromiso mediante un hash externo (`commitment_binding`, `balance_binding`), confiando en que el *prover* usó el mismo `value` secreto en la traza y en el hash.
- Además, `GoldilocksField` base tiene 64 bits; para alcanzar $\ge 100\text{--}128$ bits de seguridad frente a ataques de colisión de desafíos Fiat-Shamir en FRI, los desafíos ($\alpha, \beta, z$) deben muestrearse en la extensión cuadrática $\mathbb{F}_{p^2}$.

---

## 2. Decisión Arquitectónica Crítica: Hash Algebraico vs. BLAKE3 In-Circuit

| Enfoque | Tamaño de traza por compromiso | Tiempo de prueba estimado | Viabilidad para bloques de 4s |
| :--- | :--- | :--- | :--- |
| **Opción A (Recomendada):** Compromiso con **Poseidon2-Goldilocks** | ~32 filas × 12 columnas | ~1.5 – 4 ms | **Óptima** |
| **Opción B:** Emular `BLAKE3-512` en AIR con tablas `LogUp` (XOR/ROTR 32-bit) | ~16.000 – 32.000 filas | ~150 – 400 ms por TX | Costosa para alto TPS |

**Recomendación:** Migrar `PedersenCommitment` a **Poseidon2 sobre `GoldilocksField`** (estado de ancho $t = 12$ elementos de 64 bits, capacidad $c = 4 \implies 256$ bits de seguridad contra colisiones / 128 bits post-cuánticos, 8 rondas completas + 22 rondas parciales con S-box $x^7$). Esto mantiene el **100% de resistencia post-cuántica y cero curvas elípticas**, mientras permite verificar la apertura del compromiso dentro del STARK en milisegundos.

---

## 3. Especificación Matemática del Circuito Unificado (`ConfidentialTxAIR`)

### 3.1 Cuerpo de Extensión Cuadrática $\mathbb{F}_{p^2}$
Implementar `GoldilocksExt2` en `crates/rots-crypto-zk/src/stark/goldilocks.rs`:
- Irreducible sobre $\mathbb{F}_p$: $f(u) = u^2 - 7$ (7 es no-residuo cuadrático módulo $p = 2^{64} - 2^{32} + 1$).
- Todos los desafíos Fiat-Shamir ($\alpha_k, \beta, z_{\text{OOD}}$) y el plegado FRI final operan en $\mathbb{F}_{p^2}$ (128 bits).

### 3.2 Columnas de la Traza Multi-Columna (Ancho $W = 18$)
Para cada UTXO confidencial (entrada o salida) con monto $v \in [0, 2^{128}-1]$ y cegamiento $r \in \mathbb{F}_p^4$:
- **Columnas de Rango (4 cols):**
  - `b_lo`, `b_hi`: bits $i \in [0, 63]$ del limb bajo y limb alto de $v$.
  - `acc_lo`, `acc_hi`: acumuladores progresivos de reconstrucción:
    $$\text{acc}_{\text{lo}, i+1} = \text{acc}_{\text{lo}, i} + b_{\text{lo}, i} \cdot 2^i \quad (\text{análogo para } \text{hi})$$
  - Restricción de transición: $b(b - 1) = 0$ en cada fila y consistencia de `acc`.
  - Para evitar *overflow* en $\mathbb{F}_p$ ($p = 2^{64} - 2^{32} + 1 < 2^{64}$), descomponer $v$ en **4 limbs de 32 bits** (o verificar $v_{\text{lo}} < 2^{64}$ usando 2 limbs de 32 bits por palabra de 64 bits dentro de $\mathbb{F}_p$!).
    > **Nota clave:** Como $2^{32} \ll p$, operar en **limbs de 32 bits** con *carry* booleano explícito $c \in \{0,1\}$ elimina por completo cualquier ambigüedad de *wrap-around* módulo $p$.
- **Columnas Poseidon2 (12 cols: `s[0..12]`):**
  - Fila $0$: absorbe `(limb0, limb1, limb2, limb3, r[0..4], DOMAIN_COMMIT)`.
  - Filas $1..30$: ejecutan las 8 rondas completas ($x^7$ en los 12 estados + matriz MDS) y 22 rondas parciales ($x^7$ en `s[0]`).
  - Fila final: frontera `s[0..4] == commitment[0..4]`.
- **Columnas de Balance Global (2 cols + carries):**
  - Acumulan $\sum v_{\text{in}} - \sum v_{\text{out}} - \text{fee}$ por limbs de 32 bits con *carry* booleano, exigiendo igualdad a `0` en la última fila.

### 3.3 Polinomio Cociente Combinado y DEEP-ALI
1. Combinar todas las restricciones $C_m(X)$ (transición + frontera) con desafíos aleatorios $\alpha_m \in \mathbb{F}_{p^2}$:
   $$Q(X) = \frac{\sum_m \alpha_m \cdot C_m(X)}{Z_H(X)}$$
   Si el grado máximo de $C_m$ es $7N$ (por la S-box $x^7$ de Poseidon2), dividir $Q(X)$ en **7 segmentos** $Q_0(X), \dots, Q_6(X)$ de grado $< N$, usando blowup factor $8\times$.
2. **Muestreo Out-of-Domain (DEEP-ALI):**
   - El prover compromete las 18 columnas de traza y los 7 segmentos de $Q$.
   - El verificador deriva un punto aleatorio $z \in \mathbb{F}_{p^2} \setminus (H \cup D)$.
   - El prover entrega $T_k(z), T_k(\omega z), Q_j(z)$ y el verificador evalúa **algebraicamente** en $z$ que:
     $$\sum_m \alpha_m C_m(z) = Z_H(z) \sum_{j=0}^{6} z^j Q_j(z)$$
   - Finalmente, una única instancia **FRI** sobre la combinación aleatoria de los polinomios DEEP $\frac{P(X) - P(z)}{X - z}$ demuestra grado $< N$.

---

## 4. Plan de Ejecución por Fases

### Fase 1: Primitivas Base (`crates/rots-crypto-zk`)
1. Implementar `GoldilocksExt2` (extensión cuadrática $\mathbb{F}_{p^2}$) y NTT/FRI genérico sobre $\mathbb{F}_{p^2}$.
2. Implementar `poseidon2.rs` sobre `GoldilocksField` ($t=12$, S-box $x^7$, constantes Grain LFSR deterministas) y actualizar `PedersenCommitment` para usar Poseidon2-Goldilocks (`[GoldilocksField; 4]` = 256 bits).

### Fase 2: Motor Multi-Columna AIR + DEEP-ALI (`src/stark/air_deep.rs`)
1. Generalizar `AirQuotientProof` de 1 columna a $W$ columnas con soporte de transición ($T(X)$ y $T(\omega X)$), selectores de frontera y segmentación de cociente $Q_0..Q_{d-1}$.
2. Implementar muestreo DEEP-ALI en $z \in \mathbb{F}_{p^2}$ y verificación FRI única.

### Fase 3: Circuitos de Transacción Confidencial y Pruebas Adversariales
1. Unificar `RangeProof` (4 limbs × 32 bits, 128 bits sin *wrap-around*) + apertura Poseidon2 de `PedersenCommitment`.
2. Unificar `ExcessSignature` en `ConfidentialTxAIR` verificando apertura de todos los `input_commitments` y `output_commitments` + suma exacta con `explicit_fee`.
3. Añadir suite adversarial en `crates/rots-crypto-zk/tests/`:
   - Intentar generar un `RangeProof` válido con `value` distinto al comprometido en `PedersenCommitment` (debe fallar).
   - Intentar explotar aritmética modular $v_1 + v_2 \equiv v_{\text{out}} \pmod p$ con *overflow* (debe fallar por el rango de 32 bits + *carries* booleanos).
   - Benchmark de tiempo de prueba y verificación en `rots-tx` y `rots-utxo` para garantizar margen dentro de bloques de 4 segundos.
