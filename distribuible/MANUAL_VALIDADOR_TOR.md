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
- **Tor:** Se recomienda tener instalado **Tor Browser** (descargable libremente desde [torproject.org](https://www.torproject.org/download/)).

---

## 4. Estructura de la Carpeta Distribuible

| Archivo / Carpeta | Propósito |
| :--- | :--- |
| `rots-node.exe` | Binario de producción del nodo compilado en Rust nativo. |
| `1_iniciar_nodo_validador.bat` | Script principal para levantar el nodo y Tor automáticamente. |
| `2_crear_billetera.bat` | Crea una nueva billetera criptográfica local post-cuántica. |
| `3_consultar_saldo.bat` | Consulta tu saldo de monedas Rots en la base de datos local / RPC. |
| `4_transferir_tokens.bat` | Envía transacciones con pruebas de rango y firmas seguras. |
| `5_ver_curva_monetaria.bat` | Tabla técnica de la curva de emisión y política monetaria 2027-2050. |
| `7_conectar_con_tor.bat` | Diagnóstico interactivo del estado de los puertos Tor y consenso. |
| `rots.conf` | Archivo de configuración general (tiempos de bloque, semillas y puertos). |
| `validator.key` | Clave privada maestra de tu nodo validador. **¡Mantener en secreto!** |
| `committee_soberano.txt` | Lista de validadores autorizados para minado local (quórum 1/1). |
| `committee.txt` | Lista de validadores autorizados para consenso multi-nodo distribuido. |
| `data/` | Directorio con la base de datos de bloques, estado UTXO y clave del servicio `.onion`. |

---

## 5. Modos de Operación

### Modo 1: Minado y Validación Soberana Individual (Predeterminado)
- **Configuración:** `committee_file = ./committee_soberano.txt` en `rots.conf`.
- **Comportamiento:** Tu nodo opera como único sellador autorizado (quórum 1/1). Cada 5 segundos genera y valida un bloque, acumulando las recompensas de emisión de acuerdo con la curva monetaria preestablecida.

### Modo 2: Red Distribuida Global de Múltiples Validadores
- **Configuración:** `committee_file = ./committee.txt` en `rots.conf`.
- **Comportamiento:** Los validadores intercambian votos y propuestas de bloques cifradas a través de la red Tor.
- **Quórum BFT:** Requiere estrictamente más de dos tercios (> 2/3) de los votos del comité activo para consolidar cada bloque:
  - 1 validador: 1 voto necesario.
  - 4 validadores: 3 votos necesarios (tolera 1 nodo desconectado o malicioso).
  - 10 validadores: 7 votos necesarios (tolera 3 nodos caídos simultáneos).

---

## 6. Integración con la App Visual en Cloudflare

La aplicación web alojada en **Cloudflare Pages** ([rots-network.pages.dev](https://rots-network.pages.dev)) ofrece:
1. **Billetera en tiempo real:** Visualización de saldo, creación de direcciones y envío de fondos.
2. **Explorador de bloques:** Búsqueda por altura o hash criptográfico, visor detallado de transacciones y comisiones.
3. **Directorio de Validadores:** Mapa y listado dinámico de los nodos activos en la red Tor conectados a la semilla.

La aplicación web utiliza encabezados de red privada (`Access-Control-Allow-Private-Network`) para comunicarse de forma segura desde el navegador HTTPS hacia tu nodo local en `http://127.0.0.1:8545`.

---

## 7. Preguntas Frecuentes y Diagnóstico

### ¿Por qué aparece `Tor Control: Inactivo`?
Ocurre si Tor Browser no está instalado o fue cerrado. El nodo continuará funcionando en modo P2P directo por IP, pero para obtener anonimato y dirección `.onion`, abre Tor Browser o deja que `1_iniciar_nodo_validador.bat` lo inicie por ti.

### ¿Puedo cambiar de equipo sin perder mi dirección `.onion`?
Sí. Copia el archivo `data/onion_service.key` a tu nueva computadora dentro de la carpeta `data/`. Tor restaurará exactamente la misma dirección `.onion`.

### ¿Dónde se almacenan mis monedas minadas?
Las recompensas se asocian a las claves contenidas en `validator.key` y `data/wallet.dat`. Realiza copias de seguridad periódicas de estos archivos para salvaguardar tus fondos.
