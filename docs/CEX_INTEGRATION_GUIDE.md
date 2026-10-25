# Guía de Integración para Exchanges Centralizados (CEX)

Este documento detalla las especificaciones técnicas, endpoints y procedimientos operativos para listar el activo nativo **ROTS** en plataformas de intercambio centralizadas (Binance, Kraken, MEXC, Gate.io, OKX, Coinbase, etc.).

---

## 1. Ficha Técnica del Activo

- **Nombre del Activo:** Rots
- **Ticker:** ROTS
- **Suministro Máximo:** 100,000,000.00000000 ROTS (10,000,000,000,000,000 unidades atómicas)
- **Unidades Atómicas:** 8 decimales (`1 ROTS = 100,000,000 atomic`)
- **Modelo Contable:** UTXO (Unspent Transaction Output)
- **Algoritmo de Consenso:** 2-Chain HotStuff BFT con Prueba de Participación (PoS)
- **Tiempo de Bloque:** 2.0 segundos
- **Profundidad de Confirmación Recomendada:** 2 bloques (~4 segundos para finalidad matemática definitiva e irreversible)
- **Riesgo de Reorganización (Reorg):** 0% bajo quórum de 2/3+1 de validadores activos
- **Esquema Criptográfico:** NIST Nivel 5 Post-Cuántico (`ML-DSA-87`, `Falcon-1024`, y modo `Híbrido Dual`)
- **Función de Resumen Criptográfico:** BLAKE3-512 con separación estricta de dominios
- **Formato de Dirección:** Cadena hexadecimal de 128 caracteres (64 bytes de hash BLAKE3-512 de la clave pública post-cuántica)

---

## 2. Topología de Infraestructura para el Exchange

Para garantizar alta disponibilidad y cero tiempos de inactividad, se recomienda que el exchange despliegue al menos dos nodos completos de Rots detrás de un balanceador de carga interno:

1. **Nodo Primario (Read/Write):**
   - Ejecuta `rots-node` sincronizado con la mainnet.
   - Expone la interfaz JSON-RPC 2.0 en el puerto TCP `8545` (restringido a IPs internas).
2. **Nodo Secundario de Respaldo:**
   - Réplica exacta que procesa bloques en paralelo.
3. **Servicio de Firma Fría (Cold Wallet Signer):**
   - Máquina aislada de internet (air-gapped) con la biblioteca `rots-wallet` o binario `rots-node wallet` para firmar transacciones de retiro offline.

---

## 3. Endpoints JSON-RPC 2.0 para CEX

Todas las peticiones utilizan el estándar JSON-RPC 2.0 sobre HTTP POST.

### 3.1. Verificación del Estado de la Red

#### Método: `rots_chainId`
Retorna el identificador unívoco de la red para prevenir ataques de retransmisión (replay attacks).

**Petición:**
```json
{
  "jsonrpc": "2.0",
  "method": "rots_chainId",
  "params": [],
  "id": 1
}
```

**Respuesta:**
```json
{
  "jsonrpc": "2.0",
  "result": "rots-mainnet-1",
  "id": 1
}
```

#### Método: `rots_blockNumber`
Retorna la altura actual de la cadena localmente consolidada.

**Petición:**
```json
{
  "jsonrpc": "2.0",
  "method": "rots_blockNumber",
  "params": [],
  "id": 2
}
```

**Respuesta:**
```json
{
  "jsonrpc": "2.0",
  "result": 145020,
  "id": 2
}
```

---

### 3.2. Detección de Depósitos (Block Scanning)

El exchange debe escanear secuencialmente cada bloque confirmado para acreditar los depósitos de los usuarios.

#### Método: `rots_getBlockByNumber`
Obtiene la cabecera completa y la lista de transacciones con sus respectivas entradas y salidas.

**Petición:**
```json
{
  "jsonrpc": "2.0",
  "method": "rots_getBlockByNumber",
  "params": ["145020", "true"],
  "id": 3
}
```

**Respuesta:**
```json
{
  "jsonrpc": "2.0",
  "result": {
    "block_hash": "a1b2c3d4...",
    "parent_hash": "f5e6d7c8...",
    "height": 145020,
    "view": 145025,
    "timestamp": 1729472000,
    "proposer": "98a7b6...",
    "tx_merkle_root": "112233...",
    "state_root": "445566...",
    "tx_count": 2,
    "transactions": [
      {
        "tx_id": "0102030405...",
        "is_coinbase": false,
        "inputs_count": 1,
        "outputs": [
          {
            "recipient": "584408b7aadb2b4c0ea24fdccd7aedba2cbcac23ed5bc848bfd261719af2cc0b4800d8930d590031147c8f8d667896da70cde08673b2a5e7336ff754a8750912",
            "amount": 50000000000,
            "formatted": "500.00000000 ROTS"
          }
        ]
      }
    ]
  },
  "id": 3
}
```

**Lógica de Acreditación de Depósitos:**
1. Filtrar las salidas (`outputs`) de cada transacción cuyo `recipient` coincida con una dirección de depósito asignada a un usuario.
2. Comprobar que `current_height >= block.height + 2` (garantía de finalidad BFT de 2 bloques).
3. Registrar el UTXO generado (`tx_id`, `index`) en la base de datos interna del exchange.
4. Acreditar el saldo al usuario en el sistema contable interno.

---

### 3.3. Consulta de Saldos y UTXOs

#### Método: `rots_getBalance`
Retorna el saldo total consolidado de una dirección.

**Petición:**
```json
{
  "jsonrpc": "2.0",
  "method": "rots_getBalance",
  "params": ["584408b7aadb2b4c0ea24fdccd7aedba2cbcac23ed5bc848bfd261719af2cc0b4800d8930d590031147c8f8d667896da70cde08673b2a5e7336ff754a8750912"],
  "id": 4
}
```

**Respuesta:**
```json
{
  "jsonrpc": "2.0",
  "result": {
    "atomic": 50000000000,
    "formatted": "500.00000000 ROTS"
  },
  "id": 4
}
```

#### Método: `rots_getUtxos`
Obtiene las salidas no gastadas asociadas a una dirección para ensamblar retiros.

**Petición:**
```json
{
  "jsonrpc": "2.0",
  "method": "rots_getUtxos",
  "params": ["584408b7aadb2b4c0ea24fdccd7aedba2cbcac23ed5bc848bfd261719af2cc0b4800d8930d590031147c8f8d667896da70cde08673b2a5e7336ff754a8750912"],
  "id": 5
}
```

**Respuesta:**
```json
{
  "jsonrpc": "2.0",
  "result": [
    {
      "tx_id": "0102030405060708...",
      "index": 0,
      "amount": 50000000000
    }
  ],
  "id": 5
}
```

---

### 3.4. Procesamiento de Retiros (Withdrawals)

El flujo de retiro debe seguir el principio de firma offline segura:

1. **Construcción de Transacción (Online):**
   - Seleccionar UTXOs disponibles de la Hot Wallet.
   - Definir la salida para el destinatario (`amount`, `recipient_address`).
   - Definir la salida de cambio (change address) de la Hot Wallet si `total_inputs > amount + fee`.
   - Asignar una comisión de red mínima (ej. 1,000 unidades atómicas = 0.00001000 ROTS).

2. **Firma Criptográfica Post-Cuántica (Offline/HSM):**
   - Calcular el digest determinista `compute_sighash` para cada entrada.
   - Firmar con la clave privada post-cuántica (`ML-DSA-87` o `Falcon-1024`).
   - Empaquetar la clave pública y la firma en el `TxInput`.

3. **Transmisión de Transacción (Broadcast):**
   - Serializar la transacción completa usando el codec canónico de Rots.
   - Transmitir la cadena hexadecimal mediante `rots_sendRawTransaction`.

#### Método: `rots_sendRawTransaction`

**Petición:**
```json
{
  "jsonrpc": "2.0",
  "method": "rots_sendRawTransaction",
  "params": ["0100000001...deadbeef..."],
  "id": 6
}
```

**Respuesta:**
```json
{
  "jsonrpc": "2.0",
  "result": "4a7f28bc9910d55e7832ef093a11029c786521bcde3901f44a10de389012cdfe0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "id": 6
}
```

---

## 4. Especificación para Coinbase Rosetta API

Para plataformas que integran activos vía Rosetta (estándar abierto de Coinbase), Rots provee el siguiente mapeo:

| Endpoint Rosetta | Método Rots Correspondiente |
| :--- | :--- |
| `/network/list` | Retorna blockchain: `rots`, network: `rots-mainnet-1` |
| `/network/status` | `rots_blockNumber`, `rots_getBlockByNumber`, `rots_getNetworkInfo` |
| `/account/balance` | `rots_getBalance`, `rots_getUtxos` |
| `/block` | `rots_getBlockByNumber` |
| `/construction/submit` | `rots_sendRawTransaction` |

---

## 5. Medidas de Seguridad y Buenas Prácticas

- **Gestión de Claves Frías:** Las direcciones de depósito y la Cold Wallet deben ser generadas con el esquema post-cuántico `Hybrid` o `ML-DSA-87`.
- **Cero Reorganizaciones:** Debido a las garantías del consenso 2-Chain HotStuff BFT, una vez que un bloque tiene 2 certificados de quórum consecutivos en la cadena, es matemáticamente imposible que sea revertido sin penalizar (slash 100%) a más de un tercio de los validadores.
- **Formato Hexadecimal:** Todos los hashes y firmas se serializan en minúsculas y sin prefijo `0x` obligatorio (el deserializador de Rots acepta tanto con prefijo como sin él de forma tolerante).
