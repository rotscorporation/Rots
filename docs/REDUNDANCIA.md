# Arquitectura de Redundancia Multi-Servidor en Rots

Este documento describe la arquitectura, topología y procedimiento paso a paso para desplegar un clúster distribuido de validadores **Rots** a través de múltiples servidores físicos o instancias VPS en distintas regiones geográficas.

---

## 1. Fundamentos del Consenso Bizantino (HotStuff BFT)

Rots implementa el protocolo de consenso **HotStuff BFT de 2 cadenas** con firmas post-cuánticas **ML-DSA-87 (NIST FIPS 204 Nivel 5)**.

### Tolerancia a Fallos Bizantinos
Para garantizar seguridad y vivacidad (*safety & liveness*) frente a servidores caídos, particiones de red o adversarios bizantinos, la red se rige por la ecuación formal:
$$N \ge 3f + 1$$
Donde:
- $N$ es el número total de validadores en el comité activo.
- $f$ es el número máximo de validadores simultáneamente inoperativos o maliciosos.

| Nodos ($N$) | Fallos Tolerados ($f$) | Quórum Supermayoritario Requerido |
|:---:|:---:|:---:|
| **4** | **1** | **3 votos de 4** ($> 66.6\%$) |
| **7** | **2** | **5 votos de 7** ($> 71.4\%$) |
| **10** | **3** | **7 votos de 10** ($> 70.0\%$) |

En un despliegue de **4 servidores** ($N = 4$):
- Si **1 servidor** se apaga, pierde conectividad o se corrompe ($f = 1$), los **3 servidores restantes** continúan produciendo bloques, emitiendo votos y finalizando transacciones en disco **sin ninguna interrupción del servicio ni pérdida de datos**.

---

## 2. Topología de Red Multi-Servidor Recomendada

Para lograr redundancia geográfica real y eliminar puntos únicos de falla (SPOF), se recomienda distribuir los 4 nodos en diferentes proveedores de nube y centros de datos:

```text
       ┌────────────────────────────────────────────────────────┐
       │                RED P2P ROTS (TCP Framing)              │
       └──────────────────────────┬─────────────────────────────┘
                                  │
         ┌────────────────────────┼────────────────────────┐
         │                        │                        │
         ▼                        ▼                        ▼
 ┌───────────────┐        ┌───────────────┐        ┌───────────────┐
 │ Servidor 1    │◄──────►│ Servidor 2    │◄──────►│ Servidor 3    │
 │ AWS Frankfurt │        │ Hetzner NBG   │        │ GCP Iowa      │
 │ 198.51.100.10 │        │ 203.0.113.20  │        │ 192.0.2.30    │
 │ Puerto: 9001  │        │ Puerto: 9001  │        │ Puerto: 9001  │
 └───────┬───────┘        └───────┬───────┘        └───────┬───────┘
         ▲                        ▲                        ▲
         │                        │                        │
         └────────────────────────┼────────────────────────┘
                                  ▼
                          ┌───────────────┐
                          │ Servidor 4    │
                          │ OVH Roubaix   │
                          │ 198.51.100.40 │
                          │ Puerto: 9001  │
                          └───────────────┘
```

---

## 3. Despliegue en Producción (Linux / Systemd)

### Paso 1: Inicializar Clúster y Generar Claves
En tu máquina administradora segura o servidor de configuración:
```bash
cargo run -p rots-node -- cluster-init 4 ./cluster 9001
```
Este comando genera:
1. `committee.txt`: Descriptor unificado del comité con las 4 identidades post-cuánticas y pesos.
2. `node1/`, `node2/`, `node3/`, `node4/`: Cada carpeta contiene:
   - `validator.key`: Clave privada ML-DSA-87 del nodo correspondiente.
   - `rots.conf`: Archivo de configuración del nodo.
   - `data/`: Directorio de la base de datos con el Bloque Génesis determinista pre-inicializado.

### Paso 2: Configurar Direcciones IP Públicas
Edita los archivos `rots.conf` para vincular las IPs públicas de cada servidor.
Por ejemplo, en `node1/rots.conf`:
```ini
node_id = 1
listen = 0.0.0.0:9001
peer = 203.0.113.20:9001
peer = 192.0.2.30:9001
peer = 198.51.100.40:9001
data_dir = /var/lib/rots/data
validator_key = /etc/rots/validator.key
committee_file = /etc/rots/committee.txt
block_time_secs = 2
```

### Paso 3: Desplegar en cada Servidor Remoto
Copia los binarios y credenciales al servidor respectivo mediante SCP:
```bash
# Copiar binario release
scp target/release/rots-node usuario@198.51.100.10:/usr/local/bin/

# Copiar configuración y claves de node1
scp -r ./cluster/node1/* usuario@198.51.100.10:/var/lib/rots/
```

### Paso 4: Servicio Systemd para Alta Disponibilidad
Crea `/etc/systemd/system/rots.service` en el servidor:
```ini
[Unit]
Description=Rots Validator Node
After=network.target

[Service]
Type=simple
User=rots
WorkingDirectory=/var/lib/rots
ExecStart=/usr/local/bin/rots-node start /var/lib/rots/rots.conf
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Habilitar e iniciar:
```bash
sudo systemctl daemon-reload
sudo systemctl enable rots
sudo systemctl start rots
```

---

## 4. Despliegue Local con Docker Compose (Pruebas de Resiliencia)

Para probar la redundancia y tolerancia a fallos en un entorno aislado:

1. **Inicializar configuraciones del clúster**:
   - En Windows:
     ```powershell
     .\scripts\bootstrap-cluster.ps1
     ```
   - En Linux/macOS:
     ```bash
     chmod +x scripts/bootstrap-cluster.sh
     ./scripts/bootstrap-cluster.sh
     ```

2. **Iniciar los 4 nodos validadores en paralelo**:
   ```bash
   docker compose up -d
   ```

3. **Inspeccionar los logs en tiempo real**:
   ```bash
   docker compose logs -f rots-validator-1
   ```

4. **Simular Caída de un Servidor (Prueba de Tolerancia Bizantina)**:
   ```bash
   # Apagar intencionalmente el validador 4
   docker stop rots-validator-4

   # Verificar que los validadores 1, 2 y 3 continúan alcanzando quórum (3/4)
   docker compose logs -f rots-validator-1
   ```
   Observarás que la cadena continúa avanzando de forma ininterrumpida. Al reiniciar el validador 4 (`docker start rots-validator-4`), este se reconecta automáticamente vía P2P y sincroniza los bloques pendientes.

---

## 5. Reglas de Cortafuegos (Firewall)

Para permitir la comunicación P2P entre los servidores del clúster:
- **Puerto 9001 TCP**: Entrada y Salida abierta entre las IPs de los validadores.
```bash
# Ejemplo UFW (Ubuntu/Debian)
sudo ufw allow from 203.0.113.20 to any port 9001 proto tcp
sudo ufw allow from 192.0.2.30 to any port 9001 proto tcp
sudo ufw allow from 198.51.100.40 to any port 9001 proto tcp
sudo ufw enable
```
