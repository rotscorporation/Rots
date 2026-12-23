# Guía de Despliegue en Google Cloud (Always Free & $300 Crédito)

Esta guía explica paso a paso cómo crear una instancia en Google Cloud Platform (GCP) que es **100% gratuita para siempre** y donde **nunca hay problemas de capacidad**.

---

## 1. Crear tu cuenta o acceder a la consola

1. Entra a: **[https://cloud.google.com/free](https://cloud.google.com/free)**
2. Haz clic en **"Start Free"** o **"Empezar gratis"** con tu cuenta de Google / Gmail.
3. Google te otorga automáticamente **\$300 USD de crédito gratuito** durante 90 días, y además tienes la máquina `e2-micro` gratis de por vida (*Always Free*).

---

## 2. Crear la Máquina Virtual en Google Cloud

1. Entra a la consola: **[https://console.cloud.google.com/](https://console.cloud.google.com/)**
2. En el menú de la izquierda ($\equiv$), ve a:
   👉 **Compute Engine** $\rightarrow$ **VM instances** (Instancias de VM).
3. Haz clic en el botón superior: **`Create Instance`** (Crear instancia).
4. **Configuración recomendada (Always Free permanente):**
   * **Name (Nombre):** `rots-node-1`
   * **Region (Región):** Selecciona una de estas tres regiones de EE.UU. (donde es 100% Always Free):
     * `us-central1` (Iowa)
     * `us-east1` (South Carolina)
     * `us-west1` (Oregon)
   * **Machine configuration (Configuración de máquina):**
     * Series: **`E2`**
     * Machine type: **`e2-micro`** (2 vCPU, 1 GB de memoria).
       *(Google te mostrará un mensaje indicando que las primeras 744 horas al mes son 100% gratis).*
   * **Boot disk (Disco de arranque):**
     * Haz clic en **Change** (Cambiar).
     * Operating system: **`Ubuntu`**.
     * Version: **`Ubuntu 24.04 LTS`** (x86_64).
     * Size: **`30 GB`** (Standard persistent disk).
     * Haz clic en **Select**.
   * **Firewall (Cortafuegos):**
     * Marca las dos casillas:
       ☑ **Allow HTTP traffic**
       ☑ **Allow HTTPS traffic**
5. Haz clic en el botón azul abajo del todo: **`Create`** (Crear).

---

## 3. Conectarte a la máquina con 1 solo clic

En Google Cloud **no necesitas descargar claves complicadas**:
1. En la lista de **VM instances**, verás tu máquina `rots-node-1` con un círculo verde.
2. A la derecha, verás un botón que dice:
   👉 **`SSH`**
3. Haz clic en **`SSH`**: se abrirá una ventana de terminal negra directamente en tu navegador, lista para usar.

---

## 4. Abrir el Puerto 9001 (P2P) en Google Cloud

Para que el nodo participe en el consenso P2P con otros validadores:
1. En el menú de la izquierda ($\equiv$), ve a:
   👉 **VPC network** $\rightarrow$ **Firewall** (Cortafuegos).
2. Haz clic en **`Create Firewall Rule`** (Crear regla de cortafuegos).
3. Configuración:
   * **Name:** `rots-p2p`
   * **Targets:** `All instances in the network` (Todas las instancias).
   * **Source IPv4 ranges:** `0.0.0.0/0`
   * **Protocols and ports:**
     * Marca **TCP** y escribe: `9001`
4. Haz clic en **`Create`**.

> **Seguridad (`INFRA-01`):** El puerto JSON-RPC `8545` escucha únicamente en `127.0.0.1` y **nunca debe exponerse a Internet sin TLS** ni abrirse en reglas de firewall públicas (`0.0.0.0/0`).

Para conectar tu billetera o herramientas locales al RPC del nodo de forma segura, abre un túnel SSH local desde tu PC y apunta a `http://127.0.0.1:8545`:
```bash
ssh -L 8545:127.0.0.1:8545 <usuario>@<IP>
```
