# Manual Oficial del Operador de Nodo y Validador — ROTS Network
**Versión:** 1.0 · **Red:** Mainnet / Testnet Soberana · **Criptografía:** ML-DSA-87 + Falcon-1024 (NIST Nivel 5)

---

## 1. Introducción y Arquitectura de Validación

**ROTS** es una red de Capa 1 (*Layer 1*) de alto rendimiento con consenso **HotStuff BFT de 2 cadenas**, impulsada íntegramente por Rust y protegida con criptografía post-cuántica (PQC).

Los **Nodos Validadores** son los pilares fundamentales de la red:
1. **Reciben y validan transacciones** en la mempool (incluyendo transacciones con pruebas confidenciales Bulletproofs ZK).
2. **Proponen nuevos bloques** según el turno del algoritmo Pacemaker.
3. **Emiten votos criptográficos post-cuánticos duales** (firmados con ML-DSA-87 y Falcon-1024).
4. **Alcanzan quórum supermayoritario ($> 2/3$)** para sellar Certificados de Quórum (QC) y finalizar bloques en $1-2$ segundos.
5. **Reciben recompensas de minado** de acuerdo a la curva elíptica monetaria (hasta completar los 100M de tokens hacia el año 2050).

---

## 2. Requisitos del Sistema

### Hardware Recomendado (Nodo Validador)
* **CPU:** 4 núcleos / 8 hilos (x86_64 con AVX2 o ARM64 / Ampere).
* **Memoria RAM:** 8 GB mínimo (16 GB recomendado para buffer de mempool y verificación ZK masiva).
* **Almacenamiento:** 50 GB SSD NVMe (el motor de almacenamiento crash-safe de ROTS es altamente compacto).
* **Conexión:** 50 Mbps simétricos o superior con IP estática o dinámica asistida por túnel.
* **Sistema Operativo:** Ubuntu 22.04/24.04 LTS, Debian 12 o Windows 10/11 Server (64-bit).

### Puertos de Red Requeridos
| Puerto | Protocolo | Tipo de Tráfico | Destino / Acceso |
|:---:|:---:|---|---|
| **9001** | TCP | **Consenso P2P HotStuff BFT** | **Público / Abierto a otros validadores**. Comunicación directa entre nodos de la red. |
| **8545** | TCP (HTTP) | **API JSON-RPC 2.0** | **Privado / Tunelizado**. Acceso para billeteras, explorador y monitoreo. |

> [!IMPORTANT]
> El puerto **9001 (P2P)** debe permitir conexiones TCP directas entre los servidores del comité. El puerto **8545 (RPC)** se expone de forma soberana y anónima a través de **Tor (Onion Service v3)** o localmente a través de un proxy inverso.

---

## 3. Conexión Soberana y Anónima vía Tor (Onion Service v3)

La red ROTS opera de forma autónoma sin intermediarios corporativos. Para exponer el puerto RPC a clientes y billeteras de manera 100% segura, inmune a la censura y sin abrir puertos en el router:

### Configuración Rápida de Tor para el Validador:

1. **Instalación y Configuración Automática (Linux Ubuntu/Debian):**
   ```bash
   cd deploy/tor
   sudo bash configurar_tor.sh
   ```
2. **Generación de Dirección Onion:**
   Tor generará automáticamente tu dirección criptográfica fija:
   ```text
   http://rots4vzk2pqc98f7...abcdef1234567890.onion
   ```
3. **Acceso de Billeteras y Consultas:**
   Cualquier billetera o cliente CLI (`rots-node`) se conectará nativamente a través del proxy SOCKS5 local sin revelar tu IP física:
   ```bash
   rots-node wallet send ./mi_billetera.rots <DESTINO> <MONTO> <PASS> http://tu_nodo.onion
   ```

---

## 4. Instalación y Puesta en Marcha del Validador

### Opción A: Despliegue en Servidor Linux (VPS en Oracle / DigitalOcean / AWS / Bare Metal)

1. **Subir los binarios o compilar el código:**
   ```bash
   git clone https://github.com/rots-network/rots.git rots
   cd rots
   cargo build --release -p rots-node
   ```
2. **Generar la identidad criptográfica del validador:**
   ```bash
   target/release/rots-node keygen hybrid > validator.key
   ```
3. **Inicializar la base de datos de almacenamiento:**
   ```bash
   target/release/rots-node init ./data
   ```
4. **Crear el archivo de configuración `rots.conf`:**
   ```ini
   node_id = 1
   listen = 0.0.0.0:9001
   data_dir = /var/lib/rots/data
   validator_key = /etc/rots/validator.key
   committee_file = /etc/rots/committee.txt
   block_time_secs = 5
   rpc_addr = 127.0.0.1:8545
   max_peers = 50

   # Nodos semilla o pares de la red
   peer = IP_OTRO_VALIDADOR:9001
   ```
5. **Configurar como servicio de sistema `systemd` (`/etc/systemd/system/rots-node.service`):**
   ```ini
   [Unit]
   Description=ROTS Network Validator Daemon
   After=network.target

   [Service]
   Type=simple
   User=root
   ExecStart=/usr/local/bin/rots-node start /etc/rots/rots.conf
   Restart=always
   RestartSec=3
   LimitNOFILE=65535

   [Install]
   WantedBy=multi-user.target
   ```
6. **Iniciar y habilitar el servicio:**
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now rots-node
   ```

---

### Opción B: Despliegue en Windows (Paquete Distribuible Portable)

1. En la carpeta `distribuible/`, edita tu configuración en `rots.conf`.
2. Asegúrate de tener tu clave `validator.key` y el archivo de miembros del comité `committee.txt`.
3. Inicia el nodo con la consola de comandos:
   ```cmd
   rots-node.exe start rots.conf
   ```
4. Para exponer tu RPC a la red global de forma segura y anónima, activa el servicio Tor ejecutando `7_abrir_tor_onion_service.bat`.

---

## 5. Integración al Comité Activo de la Red (Staking)

Para que tu nodo pase de ser un **nodo observador/sincronizador** a un **nodo validador activo con derecho a voto y recompensas**:

1. **Obtener tu clave pública de validador**:
   Se encuentra dentro de tu archivo `validator.key`.
2. **Inclusión en `committee.txt`**:
   Los validadores del clúster deben incluir la clave pública y el peso de voto (*voting stake*) en el archivo de comité:
   ```text
   <VALIDATOR_ID>:<PUBLIC_KEY_HEX>:<VOTING_WEIGHT>
   ```
3. **Staking Dinámico**:
   Cuando las transacciones de staking en cadena estén activas, el nodo deposita tokens ROTS en fianza (*bonding*) llamando al módulo `rots-staking`. Si el balance supera el umbral mínimo del comité, el nodo es seleccionado automáticamente en la transición de época (*Epoch Transition*).

---

## 6. Monitoreo, Mantenimiento y Buenas Prácticas

### Comandos de Monitoreo en Vivo (Linux)
* **Ver estado del validador:**
  ```bash
  sudo systemctl status rots-node
  ```
* **Ver producción de bloques y firmas de consenso en tiempo real:**
  ```bash
  sudo journalctl -u rots-node -f -o cat
  ```

### Verificación por API JSON-RPC
Puedes consultar el estado de tu nodo desde cualquier terminal local o remota:
```bash
curl -X POST https://rpc.tudominio.com \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"rots_getNetworkInfo","params":[],"id":1}'
```

### Reglas de Seguridad Operacional (Seguridad Máxima)
1. **Protección de la Clave Privada:** El archivo `validator.key` NUNCA debe compartirse, subirse a repositorios públicos ni enviarse por chat. Realiza un respaldo en frío cifrado.
2. **Aislamiento de Puertos:** Solo el puerto `9001` debe exponerse a internet directamente. El puerto `8545` debe pasar a través del túnel de Cloudflare con WAF / Rate Limiting activado.
3. **Prevención de Doble Firma (*Equivocation*):** NUNCA ejecutes dos instancias de tu nodo validador al mismo tiempo con la misma clave `validator.key`, ya que el consenso BFT detectará la doble firma y aplicará una penalización de *slashing*.
