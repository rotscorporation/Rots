# Guía Oficial: Despliegue de ROTS Network sobre Tor Onion Services v3
**Seguridad:** 100% Soberana · **Resistencia a Censura:** Militar · **Tiempo de Bloque:** 5 segundos

---

## 1. ¿Por qué Tor para ROTS Network?

A diferencia de las soluciones centralizadas como Cloudflare, **Tor (The Onion Router)** es una red descentralizada de código abierto que no puede ser apagada, censurada ni bloqueada por ninguna corporación o gobierno.

### Ventajas Estratégicas
1. **Inmunidad a Desaparición de Intermediarios:** Si Cloudflare, AWS o cualquier CDN multinacional desaparece o cierra cuentas, tu nodo ROTS continúa operando sin alteración.
2. **Anonimato Absoluto:** Nadie en internet puede conocer la dirección IP física de tu validador ni la de los usuarios que consultan saldos o transmiten transacciones.
3. **Cero Configuración de Router (NAT Bypassing):** Funciona detrás de cualquier router doméstico, CGNAT o cortafuegos restrictivo sin abrir puertos manuales.
4. **Criptografía Ed25519 Nativa:** Las direcciones `.onion` son hashes de la clave pública del servicio, lo que garantiza autenticidad y cifrado de extremo a extremo sin depender de autoridades certificadoras (CA).

---

## 2. Ajuste de Cadencia Temporal: Bloques de 5 Segundos

Para garantizar la estabilidad y tolerancia a fallos en redes globales enrutadas por Tor:
* El tiempo objetivo por bloque en el Pacemaker BFT se ha calibrado a **5 segundos** (`block_time_secs = 5`).
* Esto otorga una ventana temporal holgada (~5.000 ms) que absorbe la latencia inherente de los circuitos Tor (que oscila entre 350 ms y 1.000 ms), permitiendo a los validadores intercambiar votos y emitir Certificados de Quórum (QC) de forma limpia y sin riesgo de saltos de vista accidentales (*view timeouts*).

---

## 3. Instalación Rápida en Servidores Linux (Ubuntu / Debian)

1. En tu servidor donde corre el nodo ROTS, ejecuta el script automatizado:
   ```bash
   cd deploy/tor
   sudo bash configurar_tor.sh
   ```
2. El script instalará Tor, configurará el servicio oculto y mostrará tu dirección soberana:
   ```text
   http://rots4vzk2pqc98f7...abcdef1234567890.onion
   ```
3. A partir de ese momento, tu nodo atiende peticiones JSON-RPC tanto en el puerto `80` como en el `8545` de esa dirección Onion.

---

## 4. Cómo Conectarse al Nodo ROTS por Tor

### Opción A: Billetera CLI Nativa en Rust (`rots-node`)
El binario `rots-node` incluye un **cliente SOCKS5 puro implementado en Rust** (RFC 1928). Cuando ingresas una URL `.onion`, enruta automáticamente la consulta a través de tu cliente local de Tor (puertos `9050` o `9150`):

```bash
# Envío de fondos con firma post-cuántica ML-DSA-87 + Falcon-1024 a través de Tor
rots-node wallet send ./mi_billetera.rots <DESTINO_HASH512> 10.5 MiClaveSecreta http://rots4vzk...onion
```

### Opción B: Navegador Web Soberano (Brave o Tor Browser)
1. Abre **Brave Browser** (con soporte Tor nativo) o **Tor Browser**.
2. Abre la interfaz visual (`app_billetera.html` o `index.html`).
3. En el campo **Endpoint RPC**, ingresa tu dirección Onion:
   ```text
   http://rots4vzk...onion
   ```
4. Verás las métricas en vivo de la red, altura de bloque, mempool y estado de UTXOs con anonimato total.

---

## 5. Arquitectura del Servicio Tor

```
                      RED DESCENTRALIZADA TOR (6 SALTOS)
┌──────────────────────┐                           ┌──────────────────────┐
│  Billetera / Cliente │                           │    Nodo Validador    │
│  (rots-node / Brave) │                           │     ROTS Network     │
└──────────┬───────────┘                           └──────────▲───────────┘
           │ SOCKS5 (127.0.0.1:9050)                          │ 127.0.0.1:8545
           ▼                                                  │
┌──────────────────────┐    Circuitos Cifrados     ┌──────────┴───────────┐
│     Cliente Tor      │ ◄───────────────────────► │ Demonio Tor (Onion)  │
└──────────────────────┘                           └──────────────────────┘
```
