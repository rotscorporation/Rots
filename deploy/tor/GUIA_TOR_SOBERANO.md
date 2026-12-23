# Guía Oficial: Despliegue de ROTS Network sobre Tor Onion Services v3
**Seguridad:** 100% Soberana · **Resistencia a Censura:** Militar · **Tiempo de Bloque:** 4 segundos

---

## 1. ¿Por qué Tor para ROTS Network?

A diferencia de las soluciones centralizadas como Cloudflare, **Tor (The Onion Router)** es una red descentralizada de código abierto que no puede ser apagada, censurada ni bloqueada por ninguna corporación o gobierno.

### Ventajas Estratégicas
1. **Inmunidad a Desaparición de Intermediarios:** Si Cloudflare, AWS o cualquier CDN multinacional desaparece o cierra cuentas, tu nodo ROTS continúa operando sin alteración.
2. **Anonimato Absoluto:** Nadie en internet puede conocer la dirección IP física de tu validador ni la de los usuarios que consultan saldos o transmiten transacciones.
3. **Cero Configuración de Router (NAT Bypassing):** Funciona detrás de cualquier router doméstico, CGNAT o cortafuegos restrictivo sin abrir puertos manuales.
4. **Criptografía Ed25519 Nativa:** Las direcciones `.onion` son hashes de la clave pública del servicio, lo que garantiza autenticidad y cifrado de extremo a extremo sin depender de autoridades certificadoras (CA).

---

## 2. Ajuste de Cadencia Temporal: Bloques de 4 Segundos

Para garantizar la estabilidad y tolerancia a fallos en redes globales enrutadas por Tor:
* El tiempo objetivo por bloque en el Pacemaker BFT se ha calibrado a **4 segundos** (`block_time_secs = 4`).
* Esto otorga una ventana temporal holgada (~4.000 ms) que absorbe la latencia inherente de los circuitos Tor (que oscila entre 350 ms y 1.000 ms), permitiendo a los validadores intercambiar votos y emitir Certificados de Quórum (QC) de forma limpia y sin riesgo de saltos de vista accidentales (*view timeouts*).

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
3. A partir de ese momento, tu servicio oculto `.onion` enruta exclusivamente el tráfico P2P del validador (`127.0.0.1:9001`). La API JSON-RPC permanece confinada a `127.0.0.1:8545` (no se expone en `.onion:80` ni en `.onion:8545` por seguridad operativa).

---

## 4. Cómo Operar el Nodo ROTS con Tor

### Opción A: Billetera CLI Nativa en Rust (`rots-node`) contra tu RPC local
El tráfico P2P entre validadores viaja exclusivamente por Tor (`.onion:9001`), mientras que la API JSON-RPC se mantiene confinada a `127.0.0.1:8545`:

```bash
# Envío de fondos con firma post-cuántica ML-DSA-87 + Falcon-1024 contra tu nodo local (usa 127.0.0.1:8545 por defecto y solicita contraseña por prompt interactivo)
rots-node wallet send ./mi_billetera.rots <DESTINO_HASH512> 10.5
```

### Opción B: Interfaz Web Local (`explorer/index.html`)
1. Abre **Brave Browser** o tu navegador local.
2. Abre la interfaz visual (`index.html`).
3. En el campo **Endpoint RPC**, ingresa tu nodo local:
   ```text
   http://127.0.0.1:8545
   ```
4. Verás las métricas en vivo de la red, altura de bloque, mempool y estado de UTXOs mientras el nodo sincroniza bloques y transacciones por la red Tor.

---

## 5. Arquitectura del Servicio Tor

```
                      RED DESCENTRALIZADA TOR (6 SALTOS)
┌──────────────────────┐                           ┌──────────────────────┐
│  Otros Validadores   │                           │    Nodo Validador    │
│   ROTS (P2P Tor)     │                           │     ROTS Network     │
└──────────┬───────────┘                           └──────────▲───────────┘
           │ SOCKS5 (127.0.0.1:9050)                          │ 127.0.0.1:9001 (P2P)
           ▼                                                  │ (RPC local: 127.0.0.1:8545)
┌──────────────────────┐    Circuitos Cifrados     ┌──────────┴───────────┐
│     Cliente Tor      │ ◄───────────────────────► │ Demonio Tor (Onion)  │
└──────────────────────┘                           └──────────────────────┘
```

---

## 6. Consenso P2P Distribuido entre Múltiples Validadores sobre Tor

Para que la red sea completamente descentralizada y no dependa de un solo servidor o PC, varios validadores independientes pueden conectarse entre sí a través de sus servicios `.onion`.

### Tolerancia a Fallos BFT (HotStuff)
El consenso de Rots opera bajo la regla clásica bizantina:
$$\text{Total Nodos } N = 3f + 1 \quad\implies\quad \text{Quórum } Q > \frac{2}{3} N$$

* **1 Validador:** Quórum = 1. Minado individual soberano.
* **4 Validadores:** Quórum = 3 votos. Tolera **1 nodo caído** o malicioso sin detener la red.
* **7 Validadores:** Quórum = 5 votos. Tolera **2 nodos caídos**.
* **10 Validadores:** Quórum = 7 votos. Tolera **3 nodos caídos**.

Si un validador se apaga, pierde internet o sufre un corte de energía, los restantes continúan proponiendo y sellando bloques ininterrumpidamente cada 4 segundos.

### Paso a Paso para Conectar Múltiples Validadores:

#### 1. Cada participante levanta su Servicio Oculto Tor
En cada máquina (Linux o Windows):
- Se expone el puerto `9001` hacia el nodo local `127.0.0.1:9001`.
- Tor genera la dirección `.onion` única del nodo (por ejemplo: `validadorA.onion`).

#### 2. Configurar `rots.conf` en cada máquina
Cada operador edita su archivo `rots.conf` e ingresa las direcciones `.onion` de los otros validadores:

```ini
# En el Nodo A:
node_id = 1
listen = 127.0.0.1:9001
rpc_addr = 127.0.0.1:8545
tor_only = true
peer = validadorB.onion:9001
peer = validadorC.onion:9001
peer = validadorD.onion:9001

# En el Nodo B:
node_id = 2
listen = 127.0.0.1:9001
rpc_addr = 127.0.0.1:8545
tor_only = true
peer = validadorA.onion:9001
peer = validadorC.onion:9001
peer = validadorD.onion:9001
```

#### 3. Compartir las Claves Públicas en `committee.txt`
Cada validador obtiene su ID de validador (clave pública Falcon-1024 / ML-DSA) al arrancar o inspeccionar `validator.key`.
Todos los validadores deben tener el mismo archivo `committee.txt` con la lista de participantes:

```text
# Claves públicas de los 4 validadores fundadores (peso de voto: 1)
77523c8170eae865858f8698c06eca09464c0d052f202c1cc3096e36f0fe8be4...:1
33902f84918e77281bc89a64f33190ab77281bc89a64f33190ab77281bc89a64...:1
a84918e77281bc89a64f33190ab77281bc89a64f33190ab77281bc89a64f3319...:1
d81bc89a64f33190ab77281bc89a64f33190ab77281bc89a64f33190ab77281b...:1
```

#### 4. Arrancar los Nodos
`rots-node` detecta automáticamente que los peers son direcciones `.onion`, se conecta a través del proxy local SOCKS5 (puerto 9050 o 9150), realiza el apretón de manos (*handshake*) P2P criptográfico y los validadores comienzan a coordinar el consenso BFT a través de los circuitos cifrados de Tor.
