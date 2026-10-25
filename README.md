# Rots

**Rots** es una cadena de bloques soberana de Capa 1 (Layer 1) implementada al **100% en Rust**, diseñada con seguridad militar post-cuántica, política monetaria inmutable, consenso BFT con alta redundancia multi-servidor y estricta resistencia a la censura.

---

## Características Principales

### 1. Criptografía Post-Cuántica Militar (NIST Nivel 5)
- **ML-DSA-87 (Dilithium-5)**: Estándar oficial NIST FIPS 204 para firmas digitales resistentes a ataques cuánticos (Algoritmo de Shor).
- **Falcon-1024 (FN-DSA)**: Estándar NIST FIPS 206 basado en retículos NTRU con soporte compacto de firmas.
- **Esquema Híbrido Dual**: Exige la validación simultánea sobre dos problemas matemáticos independientes de retículos para autorizar transacciones.
- **BLAKE3-512 XOF**: Hash criptográfico militar de 512 bits con separación estricta de dominios y 256 bits de resistencia efectiva frente al algoritmo de Grover.
- **Merkle Tree 512**: Árbol de Merkle binario determinista inmune a ataques de duplicación de nodos impares (CVE-2012-2459).

### 2. Política Monetaria Canónica (2026 - 2050)
- **Límite Inmutable Absoluto**: 100.000.000 de tokens ($10^{16}$ unidades atómicas a 8 decimales).
- **Curva de Suministro Elíptica Sin Look-Ahead Bias**:
  $$S(t) = 100.000.000 \cdot \sqrt{1 - \left(1 - \frac{t}{290}\right)^2}$$
  - **Inicio ($t = 0$ — Octubre 2026)**: $S(0) = 0$ tokens. Impulso inicial de alta distribución.
  - **Mitad ($t = 145$ meses — Dic 2038 / Ene 2039)**: $S(145) \approx 86.602.540$ tokens ($86.60\%$).
  - **Final ($t = 290$ meses — Diciembre 2050)**: $S(290) = 100.000.000$ tokens ($100.00\%$).
  - **Post-2050 ($t > 290$)**: Subsidio de bloque = $0$. La red se sostiene 100% por comisiones mínimas.

### 3. Resistencia a la Censura y Anti-MEV
- **Listas de Inclusión Forzada (crLists)**: Los validadores publican listas obligatorias de transacciones no confirmadas en cola. Cualquier bloque propuesto que omita transacciones de la crList teniendo espacio disponible es rechazado automáticamente.
- **Mempool Cifrada por Umbral (`rots-crypto-threshold`)**:
  - DKG y Verifiable Secret Sharing (VSS de Feldman) sobre el grupo Ristretto255.
  - El usuario cifra su transacción bajo la clave pública maestra del comité $Y$. El proponente incluye el texto cifrado sin conocer remitente, destinatario ni montos.
  - Tras comprometer el orden del bloque en BFT, el comité emite cuotas de descifrado parciales con pruebas de conocimiento cero DLEQ de Chaum-Pedersen para reconstruir y ejecutar la transacción.

### 4. Saldos Confidenciales y Privacidad (`rots-crypto-zk`)
- **Compromisos de Pedersen Homomórficos**: $C = v \cdot G + r \cdot H$, con generador NUMS (*Nothing Up My Sleeve*) $H$.
- **Conservación de Saldo sin Revelar Montos**: Verificación de $\sum C_{in} - \sum C_{out} - \text{Fee} \cdot G = \Delta r \cdot H$ mediante firmas de exceso Schnorr.
- **Pruebas de Rango Zero-Knowledge**: Pruebas disyuntivas 1-de-2 que garantizan $v \in [0, 2^{64}-1]$, imposibilitando la inflación encubierta o desbordamientos enteros.

### 5. Consenso Asíncrono BFT y Redundancia Multi-Servidor
- **Motor HotStuff de 2 Cadenas (`rots-consensus-bft`)**: Finalidad definitiva garantizada en 1-2 segundos sin riesgo de bifurcación ni reorganización.
- **Tolerancia a Fallos Bizantinos ($N = 3f + 1$)**: En un clúster de 4 servidores, tolera la caída o corrupción de 1 servidor sin interrupción del servicio. Quórum supermayoritario estricto ($> 2/3$).
- **Red P2P sobre Tokio (`rots-network`)**: Enmarcado binario delimitado por longitud, sumas de comprobación BLAKE3-512, libro de peers (`PeerBook`) con baneo automático y motor de difusión gossip deduplicado en $O(1)$.

### 6. Billetera Cifrada con Argon2id (`rots-wallet`)
- Cifrado local de claves privadas en disco (`.rots`) mediante **Argon2id** (64 MiB RAM, 3 iteraciones) y BLAKE3-Keyed MAC.
- Borrado seguro de secretos en memoria RAM mediante `Zeroize` tras salir de ámbito.

---

## Arquitectura Ultra-Modular (17 Crates)

```text
rots/
├── Cargo.toml                     # Workspace raíz
├── Dockerfile                     # Construcción multi-stage de producción
├── docker-compose.yml             # Clúster de 4 validadores con tolerancia bizantina
├── scripts/
│   ├── bootstrap-cluster.ps1      # Inicializador de clúster para Windows
│   └── bootstrap-cluster.sh       # Inicializador de clúster para Linux/macOS
├── docs/
│   └── REDUNDANCIA.md             # Guía de despliegue multi-servidor y alta disponibilidad
└── crates/
    ├── rots-types/                # Tipos primitivos: Amount, BlockHeight, U256 (isqrt)
    ├── rots-monetary/             # Curva elíptica 2026-2050 y calculadora de subsidio
    ├── rots-crypto-hash/          # BLAKE3-512 y Merkle Tree anti-CVE-2012-2459
    ├── rots-crypto-pqc/           # ML-DSA-87, Falcon-1024 y esquema Híbrido dual
    ├── rots-crypto-threshold/     # DKG, Feldman VSS, cifrado por umbral y pruebas DLEQ
    ├── rots-crypto-zk/            # Compromisos de Pedersen, exceso Schnorr y Range Proofs
    ├── rots-tx/                   # Transacciones, entradas, salidas, coinbase y sighash
    ├── rots-utxo/                 # Grafo UTXO, validación PQC y rollback atómico
    ├── rots-mempool/              # Mempool por fee-rate y protocolo crLists
    ├── rots-consensus-types/      # Bloques, cabeceras, votos y Quorum Certificates
    ├── rots-consensus-bft/        # Máquina de estados HotStuff BFT y Pacemaker
    ├── rots-storage/              # Persistencia atómica crash-safe en disco
    ├── rots-network/              # Transporte P2P asíncrono TCP y Gossip sobre Tokio
    ├── rots-wallet/               # Keystore cifrado con Argon2id y gestión de cuentas
    ├── rots-staking/              # Staking dinámico, épocas, penalizaciones y elección de comités
    ├── rots-rpc/                  # Servidor API JSON-RPC 2.0 y HTTP con soporte CORS
    └── rots-node/                 # Binario ejecutable soberano CLI y daemon de clúster
```

---

## Guía Rápida de Uso

### 1. Ejecutar las Pruebas Unitarias e Integración
```bash
cargo test --workspace
```
*(86 pruebas unitarias e integración pasando con 0 advertencias y 0 errores).*

### 2. Inspeccionar la Curva de Emisión (2026-2050)
```bash
cargo run -p rots-node -- curve
```

### 3. Crear una Billetera Cifrada con Contraseña
```bash
cargo run -p rots-node -- wallet create ./mi_billetera.rots hybrid MiPasswordSecreto2026!
```

### 4. Inspeccionar la Billetera y Validar Contraseña
```bash
cargo run -p rots-node -- wallet show ./mi_billetera.rots MiPasswordSecreto2026!
```

### 5. Despliegue de Clúster Multi-Servidor Redundante

#### Opción A: Despliegue con Docker Compose (4 Validadores)
```bash
# 1. Generar configuraciones y claves para los 4 nodos
cargo run -p rots-node -- cluster-init 4 ./cluster 9001

# 2. Levantar el clúster con 1 servidor de tolerancia a fallos
docker compose up -d

# 3. Monitorear consenso en tiempo real
docker compose logs -f rots-validator-1
```

#### Opción B: Ejecución Nativa de un Nodo
```bash
cargo run -p rots-node -- start ./cluster/node1/rots.conf
```

### 6. Consultar la API JSON-RPC 2.0 (HTTP)
```bash
# Consultar estado de la red y staking
curl -s -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"rots_getStakeInfo","params":[],"id":1}'

# Consultar saldo de una dirección post-cuántica
curl -s -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"rots_getBalance","params":["<DIRECCION_HASH512>"],"id":2}'
```

Para una guía completa de despliegue en producción sobre servidores en la nube (AWS, Hetzner, GCP), consulta [docs/REDUNDANCIA.md](docs/REDUNDANCIA.md).

---

## Licencia

Distribuido bajo licencia MIT o Apache-2.0. Desarrollado por Allianz.
