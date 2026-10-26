# Manual Integral del Operador de Nodo y Validador — ROTS Network

## 1. Visión General del Sistema

**ROTS** es una red de infraestructura de registro distribuido (DLT) soberana, diseñada con criptografía poscuántica resistente a ataques de computación cuántica universal (NIST Nivel 5: **ML-DSA-87** para identidades y **Falcon-1024** para firmas compactas de alta velocidad), consenso tolerante a fallos bizantinos (**HotStuff BFT**) y privacidad de transporte nativa mediante servicios ocultos **Tor v3** (`.onion`).

---

## 2. Arquitectura de Red y Flujo Autónomo

Cuando ejecutas el nodo en tu equipo, se inicia la siguiente secuencia autónoma:

```mermaid
flowchart TD
    A["Doble clic en 1_iniciar_nodo_validador.bat"] --> B{"¿Tor activo en puerto 9151/9051?"}
    B -- No --> C["Auto-arranque de Tor Browser en segundo plano"]
    B -- Sí --> D["Autenticación mediante control_auth_cookie"]
    C --> D
    D --> E["Comando ADD_ONION: Creación de servicio oculto v3"]
    E --> F["Generación de dirección *.onion:9001"]
    F --> G["Persistencia en data/onion_service.key"]
    G --> H["Registro automático en Cloudflare Pages (/api/peers)"]
    H --> I["Descarga periódica de validadores pares"]
    I --> J["Inicio de Consenso BFT y Sellado de Bloques (5s)"]
    J --> K["Servidor JSON-RPC activo en http://127.0.0.1:8545"]
```

---

## 3. Requisitos del Sistema

- **Sistema Operativo:** Windows 10 / Windows 11 (64 bits), Linux o macOS.
- **Memoria RAM:** Mínimo 2 GB (Recomendado 4 GB).
- **Almacenamiento:** Mínimo 1 GB de espacio libre para la base de datos crash-safe.
- **Conectividad:** Conexión a Internet estándar. **No se requiere abrir puertos en el router (NAT)** ni poseer una dirección IP pública fija, ya que Tor establece túneles bidireccionales cifrados de extremo a extremo.
- **Tor:** Se recomienda tener instalado **Tor Browser** (descargable libremente desde [torproject.org](https://www.torproject.org/download/)). El script de inicio lo detecta y abre automáticamente.

---

## 4. Estructura de la Carpeta Distribuible

| Archivo / Carpeta | Propósito |
| :--- | :--- |
| `rots-node.exe` | Binario de producción del nodo compilado en Rust nativo optimizado. |
| `1_iniciar_nodo_validador.bat` | Script principal para verificar Tor, provisionar el servicio `.onion` e iniciar el nodo. |
| `2_crear_billetera.bat` | Crea una nueva billetera criptográfica local post-cuántica desde consola. |
| `3_consultar_saldo.bat` | Consulta tu saldo de monedas Rots en el conjunto UTXO confirmado. |
| `4_transferir_tokens.bat` | Envía transacciones firmadas con ML-DSA-87 + Falcon-1024 vía CLI. |
| `5_ver_curva_monetaria.bat` | Tabla técnica de la curva de emisión y política monetaria 2027-2050. |
| `7_conectar_con_tor.bat` | Diagnóstico interactivo del estado de los puertos Tor y consenso. |
| `rots.conf` | Archivo de configuración general (puertos, tiempos de bloque y semillas). |
| `validator.key` | Clave privada maestra de tu nodo validador. **¡Mantener en secreto absoluto!** |
| `committee.txt` | Lista única del comité BFT (se auto-inicializa para minado soberano 1/1). |
| `data/` | Base de datos de bloques, estado UTXO y clave privada del servicio `.onion`. |
| `LEEME_PRIMERO.txt` | Guía rápida en texto plano de 1 paso para usuarios novatos. |

---

## 5. Gestión Ágil del Comité de Validadores (`committee.txt`)

Rots unifica la administración del consenso en un único archivo: **`committee.txt`**.

### Modo 1: Minado Soberano Individual (Predeterminado)
- Si `committee.txt` no existe o está vacío, el nodo **se auto-agrega a sí mismo con peso 1** al arrancar.
- Tu nodo opera como único sellador autorizado (**Quórum 1/1**). Cada 5 segundos forja y valida un bloque, acumulando las recompensas de emisión de forma autónoma.

### Modo 2: Red Distribuida Global de Múltiples Validadores
- Para incorporar a un amigo o colega al comité, **únicamente pegas su clave pública en una nueva línea** dentro de `committee.txt`:
  ```text
  # Validador 1 (Tu nodo)
  <tu_clave_publica_hex>

  # Validador 2 (Amigo)
  <clave_publica_de_tu_amigo_hex>
  ```
- **Quórum BFT Dinámico:** El protocolo calcula automáticamente el umbral (> 2/3 de votos):
  - 1 validador: 1 voto necesario (100%).
  - 2 validadores: 2 votos necesarios.
  - 4 validadores: 3 votos necesarios (tolera 1 nodo caído).
  - 10 validadores: 7 votos necesarios (tolera 3 caídas simultáneas).

---

## 6. Billetera Web y Aplicación Remota (Cloudflare Pages)

Puedes acceder a la red desde cualquier dispositivo (PC, tablet o smartphone) ingresando a:  
👉 **[https://rots-network.pages.dev](https://rots-network.pages.dev)**

### Funcionalidades Web Integradas:
1. **Billetera Web Descentralizada (Web3 PQC):**
   - **Desbloquear:** Ingresas tu Dirección pública (128 hex chars), tu Contraseña y tu Clave Encriptada. El navegador descifra la clave privada en memoria mediante Web Crypto (**PBKDF2 SHA-512 + AES-GCM 256**).
   - **Crear Billetera:** Genera un par de claves post-cuánticas directamente en el navegador con opción de descargar tu respaldo `.json`.
   - **Transferencias Remotas:** Puedes enviar transferencias sin tener la consola abierta; la página firma la transacción y la difunde mediante el gateway global de Cloudflare (`/api/tx`).
2. **Explorador en Tiempo Real:** Visualización de bloques forjados, transacciones y emisión monetaria.
3. **Directorio P2P:** Lista en vivo de los nodos validadores activos sobre la red Tor.

---

## 7. Preguntas Frecuentes y Diagnóstico

### ¿Por qué aparece `Tor Control: Inactivo`?
Ocurre si Tor Browser no está instalado o fue cerrado. El script `1_iniciar_nodo_validador.bat` intenta abrirlo automáticamente en segundo plano. Si no lo tienes, descárgalo libremente desde [torproject.org](https://www.torproject.org/download/).

### ¿Puedo cambiar de equipo sin perder mi dirección `.onion`?
Sí. Copia el archivo `data/onion_service.key` a tu nueva computadora dentro de la carpeta `data/`. Tor restaurará exactamente la misma dirección `.onion`.

### ¿Dónde se almacenan mis monedas minadas?
Las recompensas se asocian a las claves contenidas en `validator.key` y `data/wallet.dat`. Realiza copias de seguridad periódicas de estos archivos para salvaguardar tus fondos.
