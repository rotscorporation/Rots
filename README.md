# ROTS Network

**ROTS** es una cadena de bloques soberana de Capa 1 (Layer 1) implementada en **Rust**, diseñada con criptografía post-cuántica NIST Nivel 5, consenso BFT asíncrono, privacidad confidencial opcional, política monetaria determinista de 18 decimales y soporte nativo de red P2P sobre **Tor (`.onion` v3)**.

---

## Características Principales

### 1. Criptografía Post-Cuántica (NIST Nivel 5)
- **ML-DSA-87 (FIPS 204)** y **Falcon-1024 (FIPS 206)** + **Esquema Híbrido Dual** para firmas resistentes a computación cuántica.
- **ML-KEM-1024 (FIPS 203)** para direcciones stealth post-cuánticas y encapsulamiento de salidas confidenciales.
- **BLAKE3-512 XOF** con separación de dominios y **Merkle Tree 512** inmune a CVE-2012-2459.

### 2. Política Monetaria Canónica (2026 - 2050)
- **Suministro Máximo Inmutable**: `100.000.000` ROTS (`10^26` Allianz, **18 decimales**: `1 ROTS = 10^18 Allianz`).
- **Cadencia de Bloques**: `4 segundos` por bloque (`21.600` bloques/día, `187.920.000` bloques totales en `8.700` días / 290 meses).
- **Curva Suave**:
  $$S(t) = 100.000.000 \cdot \sqrt{1 - \left(1 - \frac{t}{290}\right)^2}$$
- **Piscina de Reciclaje**: el stake confiscado por *slashing* se reintegra a futuras recompensas sin alterar el límite máximo.

### 3. Consenso, Privacidad y Anti-MEV
- **Consenso 2-Chain HotStuff BFT** (`N = 3f + 1`) con quórum supermayoritario (`> 2/3`) y rotación por época en `rots-staking`.
- **Mempool Cifrada por Umbral** (`rots-crypto-threshold`): DKG + Feldman VSS sobre Ristretto255 + pruebas DLEQ + ML-KEM-1024 para evitar *front-running* / MEV.
- **Saldos Confidenciales** (`rots-crypto-zk`): compromisos homomórficos de Pedersen, firmas de exceso Schnorr y Bulletproofs (`RangeProof` de 64 bits).
- **Red P2P sobre Tor v3** (`rots-network`):
  - Aprovisionamiento autónomo de Hidden Service `.onion` v3 (`PROTOCOLINFO`, `SAFECOOKIE`, `COOKIE`, `HASHEDPASSWORD`, `NULL`).
  - Modo **`tor_only = true`** anti-fuga de IP (escucha solo en `127.0.0.1` y enruta P2P y discovery HTTP/HTTPS por SOCKS5).
  - Supervisor periódico que activa el servicio `.onion` automáticamente aunque Tor se abra después del nodo.

---

## Arquitectura del Workspace (18 Crates)

```text
rots/
├── Cargo.toml                     # Workspace raíz (18 crates)
├── Dockerfile / docker-compose.yml
├── contracts/                     # Contratos EVM puente (WrappedRots.sol, RotsVault.sol)
├── explorer/                      # Explorador web + billetera local WASM
├── deploy/cloudflare-pages/       # Portal web + API serverless (/api/peers, /api/tx, /api/network)
└── crates/
    ├── rots-types/                # Amount (18 dec / u128), BlockHeight, U256, EpochNumber
    ├── rots-monetary/             # Curva 2026-2050, subsidio y reciclaje
    ├── rots-crypto-hash/          # BLAKE3-512 y MerkleTree512
    ├── rots-crypto-pqc/           # ML-DSA-87, Falcon-1024, Híbrido y ML-KEM-1024
    ├── rots-crypto-threshold/     # DKG, Feldman VSS, descifrado por umbral y DLEQ
    ├── rots-crypto-zk/            # Pedersen, Bulletproofs, Nullifiers y Accumulator Tree
    ├── rots-tx/                   # Transacciones, inputs/outputs, coinbase y sighash
    ├── rots-utxo/                 # UTXO set, estado consolidado de cuentas y BlockApplicator
    ├── rots-mempool/              # Mempool transparente y ciega + crLists
    ├── rots-consensus-types/      # Block, BlockHeader, Vote, QC y ValidatorSet
    ├── rots-consensus-bft/        # Motor HotStuff BFT, SafeNode y Pacemaker
    ├── rots-storage/              # Persistencia atómica crash-safe y poda de 31 días
    ├── rots-network/              # P2P TCP/Tokio, Gossip, PeerConnector y TorControlClient
    ├── rots-wallet/               # Keystore Argon2id + billetera stealth PQC
    ├── rots-staking/              # Candidatos, elección ponderada A-Res y slashing
    ├── rots-rpc/                  # Servidor HTTP JSON-RPC 2.0
    ├── rots-wasm/                 # Compilado a WebAssembly para firma PQC en navegador
    └── rots-node/                 # Binario CLI y daemon del nodo validador
```

---

## Requisitos Previos

### 1. Rust (Obligatorio para compilar desde fuente)
- **Windows**: instala [rustup-init.exe](https://rustup.rs/) junto con las herramientas de compilación C++ de Visual Studio (*Desktop development with C++*).
- **Linux (Ubuntu / Debian)**:
  ```bash
  sudo apt update && sudo apt install -y build-essential pkg-config curl
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  source "$HOME/.cargo/env"
  ```

### 2. Tor (Opcional para P2P directo; obligatorio para `.onion` y `tor_only = true`)
`rots-node` **no** embebe Tor dentro del ejecutable. Utiliza el proxy SOCKS5 y puerto de control de un Tor local:
- **Windows (fácil)**: descarga e inicia **Tor Browser** (abre `9150` SOCKS5 y `9151` ControlPort automáticamente mientras esté abierto) o instala **Tor Expert Bundle**.
- **Linux (Ubuntu / Debian)**:
  ```bash
  sudo apt update && sudo apt install -y tor
  ```
  Edita `/etc/tor/torrc` para habilitar el puerto de control local con cookie:
  ```ini
  ControlPort 9051
  CookieAuthentication 1
  CookieAuthFileGroupReadable 1
  ```
  Reinicia Tor y agrega tu usuario al grupo `debian-tor` (si corresponde):
  ```bash
  sudo systemctl restart tor
  sudo usermod -aG debian-tor "$USER"
  ```
  *(Cierra y vuelve a abrir tu sesión de terminal para aplicar el grupo).*

---

## Compilación y Verificación

```bash
# Compilar en modo optimizado (recomendado para operar un nodo real)
cargo build --release -p rots-node

# Ejecutar toda la suite de tests del workspace
cargo test --workspace --no-fail-fast
```

El ejecutable quedará en:
- **Windows**: `.\target\release\rots-node.exe`
- **Linux**: `./target/release/rots-node`

---

## Guía Rápida de Uso

> Puedes reemplazar `cargo run --release -p rots-node --` por el binario compilado (`./target/release/rots-node` en Linux o `.\target\release\rots-node.exe` en Windows).

### 1. Ver la curva de emisión (2026-2050)
```bash
cargo run --release -p rots-node -- curve
```

### 2. Crear e inspeccionar una billetera cifrada (`.rots`)
```bash
# Crear billetera (esquemas: mldsa | falcon | hybrid)
cargo run --release -p rots-node -- wallet create ./mi_billetera.rots mldsa "MiPasswordSegura2026!"

# Ver dirección y verificar contraseña
cargo run --release -p rots-node -- wallet show ./mi_billetera.rots "MiPasswordSegura2026!"
```

### 3. Levantar un nodo único o unirte a la red
Crea un archivo `rots.conf`:

```ini
node_id = 1
listen = 0.0.0.0:9001
data_dir = ./rots_data_node1
validator_key = ./rots_data_node1/validator.key
committee_file = ./rots_data_node1/committee.txt
block_time_secs = 4
rpc_addr = 127.0.0.1:8545
max_peers = 50

# Opcional: Descubrimiento automático de peers
# discovery_url = https://rots-network.pages.dev/api/peers
# discovery_interval_secs = 300

# Opcional: Privacidad estricta por Tor (solo escucha en 127.0.0.1 y solo conecta a .onion)
# tor_only = true
# view_timeout_ticks = 6
# tor_control_password = tu_password_si_usas_HashedControlPassword

# Opcional: Dirección Hash512 (128 hex) para recibir recompensas Coinbase
# reward_address = <128_HEX_CHARS>
```

Ejecuta el nodo:

- **Windows (PowerShell)**:
  ```powershell
  .\target\release\rots-node.exe start .\rots.conf
  ```
- **Linux (bash)**:
  ```bash
  ./target/release/rots-node start ./rots.conf
  ```

Si Tor / Tor Browser está abierto, verás en consola tu dirección generada:
`★ Tor Onion v3: xxxxxxxxxxxxxxxx.onion:9001`

### 4. Levantar un clúster local de 4 nodos (tolerancia BFT $f=1$)
- **Windows / Linux**:
  ```bash
  cargo run --release -p rots-node -- cluster-init 4 ./cluster 9001
  ```
  Luego abre 4 terminales y ejecuta en cada una:
  ```bash
  ./target/release/rots-node start ./cluster/node1/rots.conf
  ./target/release/rots-node start ./cluster/node2/rots.conf
  ./target/release/rots-node start ./cluster/node3/rots.conf
  ./target/release/rots-node start ./cluster/node4/rots.conf
  ```
  O con Docker Compose:
  ```bash
  docker compose up -d
  ```

### 5. Enviar una transacción desde la terminal
```bash
./target/release/rots-node wallet send ./mi_billetera.rots <DIRECCION_DESTINO_128_HEX> 10.5 "MiPasswordSegura2026!" 127.0.0.1:8545
```
*(También admite nodos RPC remotos `.onion:8545` enrutando por Tor SOCKS5).*

### 6. Consultas JSON-RPC 2.0
- **Linux (`curl`)**:
  ```bash
  curl -s -X POST http://127.0.0.1:8545 \
    -H "Content-Type: application/json" \
    -d '{"jsonrpc":"2.0","method":"rots_getNetworkInfo","params":[],"id":1}'
  ```
- **Windows (`PowerShell`)**:
  ```powershell
  Invoke-RestMethod -Uri http://127.0.0.1:8545 -Method Post -ContentType "application/json" `
    -Body '{"jsonrpc":"2.0","method":"rots_getNetworkInfo","params":[],"id":1}'
  ```

Métodos RPC principales: `rots_chainId`, `rots_blockNumber`, `rots_getNetworkInfo`, `rots_getLatestBlocks`, `rots_getBlockByNumber`, `rots_getBlockByHash`, `rots_getBalance`, `rots_getUtxos`, `rots_getAccountBalance`, `rots_getAccountHistory`, `rots_checkNullifiers`, `rots_getPruningStatus`, `rots_getStakeInfo`, `rots_getEpochInfo`, `rots_getCandidates`, `rots_sendRawTransaction`.

### 7. Usar el Explorador Web Local
Puedes abrir [explorer/index.html](explorer/index.html) sirviendo la carpeta con cualquier servidor HTTP estático (necesario para cargar `rots_wasm.wasm`):
```bash
# Ejemplo con Python 3
cd explorer && python -m http.server 8080
```
Luego abre `http://localhost:8080` en tu navegador y asegúrate de apuntar el campo RPC a `http://127.0.0.1:8545`.

---

## Variables de Entorno Soportadas (Opcionales)
- `TOR_PROXY`: dirección SOCKS5 personalizada (por defecto prueba `127.0.0.1:9050` y `127.0.0.1:9150`).
- `TOR_CONTROL_ADDR`: dirección del puerto de control Tor (por defecto prueba `127.0.0.1:9151` y `127.0.0.1:9051`).
- `TOR_CONTROL_COOKIE`: ruta manual al archivo `control_auth_cookie` / `control.authcookie`.
- `TOR_CONTROL_PASSWORD`: contraseña de control Tor si usas `HashedControlPassword`.
- `ROTS_REWARD_ADDRESS`: dirección `Hash512` (128 hex) para recompensas Coinbase.

---

## Licencia

Distribuido bajo licencia MIT o Apache-2.0.
