# Guía de Despliegue en DigitalOcean ($200 USD de Crédito Gratis)

DigitalOcean es la plataforma más rápida y amigable del mercado: un servidor se crea en **30 segundos**, todos los puertos están abiertos por defecto y **nunca hay problemas de capacidad**.

---

## 1. Crear tu cuenta con $200 de Crédito

1. Entra al enlace oficial con promoción de bienvenida:
   👉 **[https://www.digitalocean.com/](https://www.digitalocean.com/)**
2. Haz clic en **"Sign Up"** (puedes registrarte con Google / GitHub o correo).
3. Te otorgarán **\$200 USD de crédito gratis** durante 60 días para levantar todos los servidores que quieras.
4. Para verificar la cuenta, te pedirá una tarjeta o PayPal (solo hace una validación estándar de \$1 USD que se reintegra).

---

## 2. Crear tu Servidor ("Droplet") en 30 Segundos

1. En el panel principal de DigitalOcean, haz clic en el botón verde superior:
   👉 **`Create`** $\rightarrow$ **`Droplets`**.

2. **Configuración recomendada:**
   * **Choose Region (Región):** Selecciona **New York** o **Frankfurt** (las más rápidas).
   * **Choose an image (Sistema Operativo):** Selecciona **Ubuntu 24.04 (LTS) x64**.
   * **Droplet Type:**
     * Selecciona **Basic**.
     * En CPU options, elige **Regular with SSD**:
     * Elige el plan de **$6/mes** (1 GB RAM / 1 CPU) o **$12/mes** (2 GB RAM / 1 CPU).
     * *(Recuerda que está 100% cubierto por tus $200 de crédito gratuito).*
   * **Choose Authentication Method (Acceso):**
     * Para hacerlo súper fácil, selecciona: **`Password`** *(Contraseña)*.
     * Escribe una contraseña segura para el usuario `root` (ej: una que recuerdes bien con letras mayúsculas, minúsculas, números y símbolos). **¡Anótala!**
     * *(O si prefieres SSH Key, puedes subir tu clave pública `ssh-key-2026-10-24.key.pub`).*
   * **Finalize Details:**
     * En Hostname pon: `rots-validator-1`.

3. Haz clic en el botón azul:
   👉 **`Create Droplet`**.

---

## 3. Obtener la IP y Subir el Proyecto

1. En 30 segundos verás tu Droplet con una barra de progreso que se completa.
2. Al lado del nombre `rots-validator-1` aparecerá la **dirección IPv4** (por ejemplo: `142.93.120.45`). **Copia esa IP**.
3. En tu PC en Windows, ve a:
   [`Rots/deploy/digitalocean/`](file:///c:/Users/faust/Downloads/R/Rots/deploy/digitalocean)
4. Haz doble clic en:
   👉 [`subir_archivos_a_digitalocean.bat`](file:///c:/Users/faust/Downloads/R/Rots/deploy/digitalocean/subir_archivos_a_digitalocean.bat)
5. Pega la IP y escribe tu contraseña.

---

## 4. Instalar y Poner la Red a Minar

1. Abre la terminal de Windows (PowerShell) o haz clic en el botón **"Console"** directamente en la web de DigitalOcean.
2. Conéctate con:
   ```bash
   ssh root@TU_IP
   ```
3. Ejecuta:
   ```bash
   cd ~/rots_deploy
   bash instalar_servidor.sh
   ```
4. El instalador compilará ROTS, activará el servicio 24/7 y la red comenzará a producir bloques.

---

## 5. Conectar tu Billetera y Explorador Web

Por seguridad (`INFRA-01`), el JSON-RPC `8545` escucha solo en `127.0.0.1` y no debe exponerse directamente a Internet. Abre un túnel SSH local desde tu PC:
```bash
ssh -L 8545:127.0.0.1:8545 <usuario>@<IP>
```
Luego abre [`app_billetera.html`](file:///c:/Users/faust/Downloads/R/Rots/distribuible/app_billetera.html), apunta la URL del nodo RPC a `http://127.0.0.1:8545` y verás la red corriendo en vivo.
