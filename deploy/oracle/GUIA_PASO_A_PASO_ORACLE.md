# Guía Definitiva: Despliegue de ROTS Network en Oracle Cloud (Always Free)

Esta guía explica paso a paso cómo desplegar tu nodo de **ROTS Network** en un servidor gratuito de **Oracle Cloud** para tener la red funcionando 24/7 en internet a nivel mundial.

---

## 1. Crear la Instancia Gratuita en Oracle Cloud

1. Inicia sesión en la consola de [Oracle Cloud](https://cloud.oracle.com/).
2. En el menú principal, ve a **Compute** $\rightarrow$ **Instances** y haz clic en **Create Instance**.
3. **Configuración recomendada (100% Gratuita - Always Free Eligible):**
   * **Nombre:** `rots-validator-1`
   * **Image and Shape:**
     * **Image:** `Ubuntu 24.04 LTS` o `Ubuntu 22.04 LTS` (Canonical Ubuntu).
     * **Shape:** Selecciona **Ampere ARM** (`VM.Standard.A1.Flex`) con **2 a 4 OCPUs y 12 a 24 GB de RAM** (¡Es 100% gratuita de por vida!). Alternativamente puedes usar `VM.Standard.E2.1.Micro` (x86).
   * **Networking:** Asegúrate de marcar **"Assign a public IPv4 address"** (Asignar dirección IPv4 pública).
   * **Add SSH keys:**
     * Haz clic en **"Save private key"** (Guarda el archivo `.key` en tu computadora, por ejemplo en Descargas). **¡No lo pierdas, es tu acceso al servidor!**
4. Haz clic en **Create** y espera unos 60 segundos hasta que el estado cambie a **Running** (Verde).
5. Copia la **Public IP Address** que te asigna Oracle.

---

## 2. Abrir el Puerto 9001 (P2P) en el Firewall de Oracle Cloud (Crucial)

Oracle Cloud tiene un cortafuegos externo que bloquea todo el tráfico salvo SSH. Debemos abrir únicamente el puerto `9001/tcp` (P2P de consenso):

1. En la página de detalles de tu instancia, haz clic en tu **Subnet** (debajo de *Primary VNIC*).
2. Haz clic en la **Default Security List**.
3. Haz clic en el botón azul **Add Ingress Rules**.
4. Agrega la siguiente regla:
   * **Regla 1 (Consenso P2P):**
     * **Source CIDR:** `0.0.0.0/0`
     * **IP Protocol:** `TCP`
     * **Destination Port Range:** `9001`
     * **Description:** `ROTS P2P Consensus Port`
5. Haz clic en **Add Ingress Rules**.

> **Seguridad (`INFRA-01`):** El puerto JSON-RPC `8545` escucha únicamente en `127.0.0.1` y **nunca debe exponerse a Internet sin TLS** ni abrirse en reglas de firewall públicas (`0.0.0.0/0`).

---

## 3. Subir los Archivos al Servidor

Hemos dejado preparado un script que sube todo automáticamente desde Windows:

1. Ve a la carpeta `despliegue-oracle` en tu PC.
2. Haz doble clic en [`subir_archivos_a_oracle.bat`](file:///c:/Users/faust/Downloads/R/despliegue-oracle/subir_archivos_a_oracle.bat).
3. Ingresa la IP pública de tu servidor y arrastra tu archivo de clave SSH (`.key`).
4. El script subirá el código y los archivos de configuración a la carpeta `~/rots_deploy` del servidor.

---

## 4. Instalar y Levantar el Servicio en el Servidor

1. Abre la terminal de Windows (PowerShell o CMD) y conéctate por SSH:
   ```bash
   ssh -i "C:\ruta\a\tu\clave.key" ubuntu@TU_IP_PUBLICA
   ```
2. Una vez conectado al servidor, ejecuta:
   ```bash
   cd ~/rots_deploy
   sudo bash instalar_servidor.sh
   ```
3. El instalador realizará automáticamente:
   * Instalación de compilador Rust y dependencias C/C++.
   * Configuración de reglas `iptables` internas de Oracle.
   * Compilación optimizada del nodo nativo.
   * Creación del demonio de sistema `rots-node.service` para que corra 24/7 y se reinicie solo ante cualquier caída.

---

## 5. Comprobar que está Funcionando

* **Ver el estado del servicio:**
  ```bash
  sudo systemctl status rots-node
  ```
* **Ver la producción de bloques en tiempo real en la terminal:**
  ```bash
  sudo journalctl -u rots-node -f
  ```
* **Conectar la aplicación visual de forma segura mediante túnel SSH:**
  1. En tu computadora, abre un túnel SSH local hacia el puerto `8545` de loopback del servidor:
     ```bash
     ssh -L 8545:127.0.0.1:8545 <usuario>@<IP>
     ```
  2. Abre [`app_billetera.html`](file:///c:/Users/faust/Downloads/R/distribuible-rots/app_billetera.html) y mantén la URL del nodo en:
     `http://127.0.0.1:8545`
  3. Verás la altura de bloque avanzando en vivo, el quórum y podrás consultar saldos y transferir fondos sin exponer el RPC a Internet.

---

## 6. Copias de Seguridad (Backups)

1. **Backup con 1 Clic a tu PC:**
   * Haz doble clic en [`descargar_backup_de_oracle.bat`](file:///c:/Users/faust/Downloads/R/despliegue-oracle/descargar_backup_de_oracle.bat).
   * Te pedirá la IP y tu clave `.key`.
   * Comprimirá automáticamente `/var/lib/rots/data` y lo descargará en la carpeta `backups_locales` de tu computadora con fecha y hora.

2. **Backup Automático en la Nube:**
   * En la consola de Oracle Cloud $\rightarrow$ **Storage** $\rightarrow$ **Boot Volumes** $\rightarrow$ tu disco $\rightarrow$ **Backup Policy** $\rightarrow$ Asigna la política **Silver** (gratis). Oracle guardará snapshots diarios automáticamente.
