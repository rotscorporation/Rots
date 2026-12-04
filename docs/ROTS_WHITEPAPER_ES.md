# ROTS Network: Cadena de Bloques Soberana Post-Cuántica Libre de Curvas Elípticas

**Versión:** 2.0 (Arquitectura Zero-Elliptic-Curve)  
**Autor:** ROTS Corporation / Allianz  
**Idioma:** Español  

---

## 1. Resumen Ejecutivo

**ROTS Network** es una cadena de bloques de Capa 1 (Layer 1) implementada íntegramente en **Rust**, diseñada desde cero para resistir adversarios con computación cuántica a gran escala. A diferencia de las blockchains tradicionales basadas en ECDSA, Ed25519 o BLS —vulnerables al algoritmo de Shor—, ROTS elimina el 100% de las curvas elípticas de todo su stack criptográfico: firmas digitales, encapsulamiento de claves, mempool cifrada por umbral, pruebas Zero-Knowledge (STARK/FRI), consenso BFT y transporte P2P.

---

## 2. Arquitectura Criptográfica Post-Cuántica (Sin Curvas Elípticas)

### 2.1 Firmas Digitales NIST Nivel 5
ROTS soporta de manera polimórfica tres esquemas de firma basados en retículos (*lattices*):
1. **ML-DSA-87 (NIST FIPS 204):** Clave pública de `2.592 bytes`, firma de `4.627 bytes`.
2. **Falcon-1024 (NIST FIPS 206):** Clave pública de `1.793 bytes`, firma compacta de `~1.280–2.048 bytes`.
3. **Esquema Híbrido Dual:** Exige simultáneamente la validez de ML-DSA-87 y Falcon-1024, garantizando seguridad ante el eventual quiebre de cualquiera de las dos familias matemáticas.

### 2.2 Direcciones, Hashes y Árboles de Merkle
* **Función Hash Canónica:** `BLAKE3-512` (XOF) con separación estricta de dominios (`DOMAIN_TRANSACTION`, `DOMAIN_BLOCK_HEADER`, `DOMAIN_STATE_COMMITMENT`, etc.).
* **Direcciones:** Hash de 512 bits (128 caracteres hexadecimales o formato Bech32m `rots1...`).
* **MerkleTree512:** Árbol binario con separación de dominio por nivel (hojas vs. nodos internos vs. nodos promovidos), inmune a ataques de duplicación (CVE-2012-2459).

### 2.3 Encapsulamiento de Claves y Transporte P2P
* **ML-KEM-1024 (NIST FIPS 203):** Se utiliza tanto para direcciones *stealth* confidenciales como para el intercambio de claves efímero en cada conexión TCP P2P directa, derivando claves simétricas direccionales con **BLAKE3-XOF AEAD** y nonces monotónicos.

---

## 3. Privacidad Zero-Knowledge mediante STARK / FRI

Para evitar cualquier dependencia de logaritmos discretos sobre curvas elípticas (como Pedersen/Bulletproofs sobre Ristretto255), ROTS implementa un motor **STARK / FRI** en Rust puro:
* **Cuerpo Finito Goldilocks:** $p = 2^{64} - 2^{32} + 1$, con Transformada Teórica de Números (NTT) radix-2 de alta velocidad.
* **Compromisos Ocultantes:** Compromisos basados en `BLAKE3-512(DOMAIN || value_u128 || blinding_256)` de `64 bytes`.
* **Protocolo FRI:** Compromisos por capas en árboles Merkle `BLAKE3-512`, transcript determinista Fiat-Shamir y verificación de rutas Merkle en cada consulta.
* **Soporte nativo `u128`:** Las pruebas de rango (`RangeProof`) operan hasta 128 bits, cubriendo los 100.000.000 ROTS con 18 decimales ($10^{26}$ Allianz).
* **Nullifiers y Árbol Acumulador:** Prevención de doble gasto anónimo mediante `PqcNullifier` y árbol acumulador de compromisos sin revelar identidad ni monto.

---

## 4. Consenso 2-Chain HotStuff BFT y Agregación STARK

* **Finalidad Determinista:** Consenso **2-Chain HotStuff BFT** con tolerancia $N = 3f + 1$ y quórum supermayoritario $> 2/3$ del peso de stake.
* **Cadencia de Bloques:** 4 segundos por bloque (`21.600` bloques diarios).
* **View-Change Sincronizado:** `TimeoutVote` y `TimeoutCertificate` firmados por quórum $> 2/3$ para avanzar vistas de forma coordinada ante líderes caídos o particiones de red.
* **Verificación Paralela y Agregación STARK (`StarkQcProof`):**
  * Las firmas de `QuorumCertificate` se verifican en paralelo multi-hilo.
  * Para comités numerosos ($> 32$ validadores), `StarkQcProof` comprime el quórum de votos PQC en una prueba STARK/FRI verificable en tiempo constante.

---

## 5. Mempool Cifrada Anti-MEV (ML-KEM-1024 + Shamir $\mathbb{F}_p$)

Para erradicar el *front-running* y la censura:
1. El usuario cifra su transacción con **BLAKE3-XOF AEAD** bajo una clave efímera $K \in \mathbb{F}_{2^{255}-19}$.
2. Divide $K$ mediante **Shamir Secret Sharing** sobre $\mathbb{F}_{2^{255}-19}$ con umbral $t$ de $N$ validadores y publica compromisos `BLAKE3-512` por cuota.
3. Cada cuota se encapsula con la clave pública **ML-KEM-1024** del validador correspondiente.
4. Una vez sellado el orden de transacciones en el bloque BFT, los validadores publican sus cuotas verificables en $O(1)$ y la transacción se descifra por interpolación de Lagrange.
5. **Listas de Inclusión Forzada (`crLists`):** Impiden que un líder censure transacciones válidas envejecidas en mempool.

---

## 6. Política Monetaria Determinista (2026 – 2050)

* **Suministro Máximo Inmutable:** `100.000.000` ROTS (`10^{26}` Allianz).
* **Jerarquía de 18 Decimales:**
  * `1 ROTS` = `1.000.000 Sudaka` = `10^{18} Allianz`
  * `1 Sudaka` = `1.000.000 Kelly` = `10^{12} Allianz`
  * `1 Kelly` = `1.000.000 Allianz` = `10^{6} Allianz`
* **Curva de Emisión Suave (290 meses / 8.700 días / 187.920.000 bloques):**
  $$S(t) = 100.000.000 \cdot \sqrt{1 - \left(1 - \frac{t}{290}\right)^2}$$
* **Piscina de Reciclaje:** Los fondos confiscados por *slashing* (equivocación/doble voto) se reintegran gradualmente a futuras recompensas de bloque sin superar jamás el límite de 100M ROTS.

---

## 7. Red P2P, Privacidad Tor v3, Almacenamiento y Staking

* **Soporte Tor Nativo (`.onion` v3):** Aprovisionamiento autónomo de Hidden Services vía `ControlPort` y modo `tor_only = true` anti-fuga de IP.
* **Almacenamiento Sharded y Poda Rodante:** `BlockStore` con sharding jerárquico en disco, snapshots UTXO atómicos con WAL incremental y poda automática de cuerpos de bloque mayores a 31 días (`669.600` bloques) preservando cabeceras.
* **State Sync:** Nodos nuevos sincronizan el snapshot UTXO verificado por `state_root` aunque el historial antiguo haya sido podado.
* **Staking Dinámico Persistente:** Selección ponderada de comités por época (`A-Res`), registro on-chain mediante depósitos a la dirección de reserva, señales de *unbonding* y liberación tras el periodo de enfriamiento (`UNBONDING_PERIOD_BLOCKS`).
* **Billeteras Soberanas:** Cifrado local con `Argon2id` + `BLAKE3-XOF`, frases semilla de 33 palabras (256 bits de entropía + checksum) para restauración determinista en ML-DSA-87, Falcon-1024 y Híbrido, y soporte WebAssembly (`rots-wasm`) en navegador.
