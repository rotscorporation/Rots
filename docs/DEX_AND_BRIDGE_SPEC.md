# Arquitectura de Integración para Exchanges Descentralizados (DEX) & Puente wROTS

Este documento describe la infraestructura para listar Rots en exchanges descentralizados (Uniswap V3, PancakeSwap, Aerodrome, Camelot) mediante el token sintético de paridad estricta **Wrapped Rots (`wROTS`)** y el puente de custodia descentralizada.

---

## 1. Arquitectura del Puente Lock-and-Mint

Para conectar la red soberana post-cuántica de Rots con el ecosistema de finanzas descentralizadas (EVM: Ethereum, Arbitrum, Base, BSC), se utiliza un puente determinista con finalidad matemática:

```
[ Usuario en Rots ]
         |
         | 1. Transfiere ROTS a la Bóveda del Puente
         v
[ Bóveda Multi-Sig ROTS ]
         |
         | 2. Finalidad BFT (2 bloques / 4s)
         v
[ Comité de Relayers BFT ]
         |
         | 3. Ejecuta mint(usuarioEVM, monto)
         v
[ Contrato WrappedRots.sol en EVM ]
         |
         | 4. wROTS disponible para comerciar
         v
[ Pools de Uniswap V3 / DEXs ]
```

### 1.1. Operación de Depósito (Wrap: ROTS ➔ wROTS)
1. El usuario transfiere monedas nativas ROTS a la dirección de la Bóveda de Custodia del Puente en la red principal de Rots.
2. En la transacción de Rots, incluye en el campo `lock_time` o salida de datos el hash de su dirección EVM receptora (`0x...`).
3. El comité de relayers BFT monitorea bloques finalizados (2 certificados QC consecutivos).
4. El contrato inteligente [`contracts/WrappedRots.sol`](../contracts/WrappedRots.sol) ejecuta `mint(destinatarioEVM, cantidad * 10^10)`, acreditando los tokens con 18 decimales.

### 1.2. Operación de Retiro (Unwrap: wROTS ➔ ROTS)
1. El usuario llama a la función `unwrap(cantidad, direccionRotsHash512)` en el contrato `WrappedRots`.
2. El contrato quema (`burn`) inmediatamente los tokens wROTS y emite el evento `UnwrapInitiated` (con `sender` y `nonce` indexados, y la dirección Rots completa en claro en la carga útil).
3. El comité de validadores del puente detecta la quema en la cadena EVM y ensambla una transacción de liberación desde la Bóveda hacia la dirección pública Hash512 del usuario en la red Rots.

---

## 2. Creación del Pool de Liquidez en Uniswap V3

### 2.1. Par Inicial Recomendado
- **Par:** `wROTS / USDT` (o `wROTS / USDC`)
- **Nivel de Comisión (Fee Tier):** `0.30%` (3,000 ppm) para pares de activos con volatilidad estándar, o `0.05%` (500 ppm) para pares de alta liquidez.

### 2.2. Cálculo de Relación de Precios
Si el precio de lanzamiento objetivo es $1.00 USD por cada ROTS:
- `1 wROTS = 1.00 USDT`
- Se suministra la liquidez inicial (por ejemplo, 100,000 wROTS y 100,000 USDT) a través del `NonfungiblePositionManager` de Uniswap V3 en el rango de precios deseado (ej. $0.80 a $1.25 para concentración eficiente del capital).

### 2.3. Despliegue en Redes L2 de Bajo Costo
Para minimizar los costos de transacción de los usuarios, se recomienda priorizar el despliegue de `wROTS` en:
1. **Arbitrum One:** Comisiones promedio < $0.05 por swap.
2. **Base:** Alta tracción y liquidez minorista.
3. **Binance Smart Chain (BSC):** Máxima penetración en mercados emergentes.

---

## 3. Seguridad y Cero Look-Ahead Bias

1. **Equiparación 1:1 Inmutable:** No existe emisión algorítmica ni descalce de reservas: la cantidad total de `wROTS` en circulación en todas las cadenas EVM es estrictamente menor o igual a la cantidad de ROTS nativos bloqueados en la bóveda de la red principal.
2. **Finalidad Absoluta 2-Chain BFT:** El puente nunca emite `wROTS` sin antes confirmar 2 bloques consecutivos con Quorum Certificates en la cadena Rots, eliminando cualquier riesgo de doble gasto o reorganización en la capa base.
3. **Pausabilidad de Emergencia:** El contrato posee interruptor de pausa en caso de eventos anómalos en los oráculos o congestión extrema en la red EVM de destino.
