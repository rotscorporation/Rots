#!/usr/bin/env bash
# ==============================================================================
# ROTS NETWORK — SCRIPT DE INSTALACIÓN Y DESPLIEGUE EN GOOGLE CLOUD (GCP)
# Soporta: Ubuntu, Debian, Rocky Linux y RHEL (x86_64 y ARM)
# ==============================================================================

set -euo pipefail

echo "=============================================================================="
echo "         INICIANDO INSTALACIÓN DE NODO ROTS EN GOOGLE CLOUD                   "
echo "=============================================================================="

trap 'rm -rf "${RUSTUP_TMP:-}" "${TMP_CARGO_HOME:-}" "${BUILD_DIR:-}" /opt/rots-rust' EXIT

# 1. Comprobar permisos de root
if [ "$EUID" -ne 0 ]; then
  echo "[!] Por favor ejecuta este script con sudo: sudo bash instalar_servidor.sh"
  exit 1
fi

# 2. Configurar memoria Swap si la máquina tiene menos de 3 GB de RAM
TOTAL_MEM_MB=$(free -m | awk '/^Mem:/{print $2}')
if [ "$TOTAL_MEM_MB" -lt 3000 ]; then
    echo ">> [RAM detectada: ${TOTAL_MEM_MB}MB]. Configurando 3GB de memoria Swap para evitar OOM..."
    if [ ! -f /swapfile ]; then
        fallocate -l 3G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=3072
        chmod 600 /swapfile
        mkswap /swapfile
        swapon /swapfile
        echo '/swapfile none swap sw 0 0' >> /etc/fstab || true
        echo ">> Swap de 3GB activado con éxito."
    else
        swapon /swapfile 2>/dev/null || true
    fi
fi

# 3. Actualizar sistema e instalar paquetes según la distribución
echo ">> [1/6] Instalando herramientas del sistema y dependencias de compilación..."
if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y build-essential curl pkg-config libssl-dev openssl ufw git iptables-persistent
elif command -v dnf >/dev/null 2>&1; then
    dnf groupinstall -y "Development Tools" || true
    dnf install -y gcc gcc-c++ make curl pkgconfig openssl-devel openssl git iptables firewalld || true
fi

# 4. Configuración crítica de Firewall (INFRA-01 / MED-11 / M-09: Fail-closed; solo P2P 9001 y SSH 22; RPC 8545 en 127.0.0.1)
echo ">> [2/6] Configurando cortafuegos local para puerto 9001 (P2P)..."
if command -v ufw >/dev/null 2>&1; then
    ufw default deny incoming
    ufw allow 22/tcp
    ufw allow 9001/tcp
    ufw --force enable
elif command -v firewall-cmd >/dev/null 2>&1; then
    systemctl start firewalld
    systemctl enable firewalld
    firewall-cmd --set-default-zone=drop
    firewall-cmd --permanent --zone=drop --add-port=22/tcp
    firewall-cmd --permanent --zone=drop --add-port=9001/tcp
    firewall-cmd --reload
else
    echo "ERROR: No se encontró ni ufw ni firewall-cmd. Abortando fail-closed para no exponer el nodo sin cortafuegos."
    exit 1
fi

# 5. Instalar Rust si no está presente (M-09: descarga verificada por SHA-256 obligatorio, prohibido curl | sh sin verificar)
echo ">> [3/6] Verificando entorno de compilación Rust..."
if ! command -v cargo >/dev/null 2>&1; then
    if [ -z "${RUSTUP_INIT_SHA256:-}" ]; then
        echo "ERROR: cargo no está instalado y RUSTUP_INIT_SHA256 no fue especificado."
        echo "Defina RUSTUP_INIT_SHA256=<sha256_de_rustup-init> o instale Rust previamente."
        exit 1
    fi
    ARCH="$(uname -m)"
    case "$ARCH" in
        x86_64)  RUSTUP_TRIPLE="x86_64-unknown-linux-gnu" ;;
        aarch64) RUSTUP_TRIPLE="aarch64-unknown-linux-gnu" ;;
        *)       echo "ERROR: Arquitectura no soportada: $ARCH"; exit 1 ;;
    esac
    RUSTUP_TMP="$(mktemp /tmp/rustup-init.XXXXXX)"
    echo ">> Descargando rustup-init ($RUSTUP_TRIPLE) con verificación SHA-256..."
    curl --proto '=https' --tlsv1.2 -sSfL "https://static.rust-lang.org/rustup/dist/${RUSTUP_TRIPLE}/rustup-init" -o "$RUSTUP_TMP"
    echo "${RUSTUP_INIT_SHA256}  ${RUSTUP_TMP}" | sha256sum -c -
    chmod +x "$RUSTUP_TMP"
    "$RUSTUP_TMP" -y --default-toolchain stable
    rm -f "$RUSTUP_TMP"
    source "$HOME/.cargo/env" 2>/dev/null || true
    export PATH="$HOME/.cargo/bin:/root/.cargo/bin:$PATH"
else
    echo ">> Rust ya está instalado: $(cargo --version)"
fi

export PATH="$HOME/.cargo/bin:/root/.cargo/bin:$PATH"

# 6. Compilar binario de ROTS en Release
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROTS_SRC_DIR="$SCRIPT_DIR/Rots"

if [ ! -d "$ROTS_SRC_DIR" ]; then
    if [ -d "$SCRIPT_DIR/../Rots" ]; then
        ROTS_SRC_DIR="$(cd "$SCRIPT_DIR/../Rots" && pwd)"
    elif [ -d "$SCRIPT_DIR/../../Rots" ]; then
        ROTS_SRC_DIR="$(cd "$SCRIPT_DIR/../../Rots" && pwd)"
    elif [ -d "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/Cargo.toml" ]; then
        ROTS_SRC_DIR="$SCRIPT_DIR"
    fi
fi

if [ ! -d "$ROTS_SRC_DIR" ] || [ ! -f "$ROTS_SRC_DIR/Cargo.toml" ]; then
    echo "[!] Error: No se encontró el proyecto Cargo en $ROTS_SRC_DIR."
    echo "    Asegúrate de copiar la carpeta 'Rots' con su 'Cargo.toml'."
    exit 1
fi

# 7. Crear usuario del sistema sin privilegios 'rots' y aislar compilación en BUILD_DIR (INFRA-02 / AUD7-B15 / AUD10-A11)
id -u rots >/dev/null 2>&1 || useradd -r -s /bin/false -d /var/lib/rots rots
mkdir -p /var/lib/rots/data /etc/rots
BUILD_DIR="$(mktemp -d /tmp/rots-build.XXXXXX)"
cp -a "$ROTS_SRC_DIR/." "$BUILD_DIR/"
chown -R rots:rots /var/lib/rots "$BUILD_DIR"

echo ">> [4/6] Compilando rots-node en modo release nativo como usuario sin privilegios 'rots'..."
CARGO_BIN="$(command -v cargo)"
RUSTC_BIN="$(command -v rustc)"
if [ "$(dirname "$CARGO_BIN")" = "/root/.cargo/bin" ]; then
    # AUD9-M08: Exponer SOLO /root/.cargo/bin (nunca /root/.cargo completo ni credentials.toml)
    # y usar un CARGO_HOME temporal con permisos 0700 propiedad de 'rots', eliminado tras compilar.
    rm -rf /opt/rots-rust/rustup /opt/rots-rust/bin
    mkdir -p /opt/rots-rust/bin
    cp -a /root/.rustup /opt/rots-rust/rustup
    cp -a /root/.cargo/bin/. /opt/rots-rust/bin/
    chmod -R a+rX /opt/rots-rust/rustup /opt/rots-rust/bin
    TMP_CARGO_HOME="$(mktemp -d /tmp/rots-cargo-home.XXXXXX)"
    chown rots:rots "$TMP_CARGO_HOME"
    chmod 700 "$TMP_CARGO_HOME"
    su -s /bin/bash rots -c 'export RUSTUP_HOME=/opt/rots-rust/rustup CARGO_HOME="$1" PATH="/opt/rots-rust/bin:$PATH"; cd "$2" && cargo build --release --locked --bin rots-node' -- _ "$TMP_CARGO_HOME" "$BUILD_DIR"
    rm -rf "$TMP_CARGO_HOME" /opt/rots-rust
else
    su -s /bin/bash rots -c 'export RUSTC="$1"; cd "$2" && "$3" build --release --locked --bin rots-node' -- _ "$RUSTC_BIN" "$BUILD_DIR" "$CARGO_BIN"
fi

# Instalar binario en /usr/local/bin y limpiar BUILD_DIR
cp "$BUILD_DIR/target/release/rots-node" /usr/local/bin/rots-node
rm -rf "$BUILD_DIR"
chmod +x /usr/local/bin/rots-node
echo ">> Binario instalado exitosamente en /usr/local/bin/rots-node"

# 7b. Configurar /etc/rots/rots.conf
echo ">> [5/6] Configurando directorios y archivo /etc/rots/rots.conf..."

if [ -f "$SCRIPT_DIR/rots.conf" ]; then
    cp "$SCRIPT_DIR/rots.conf" /etc/rots/rots.conf
else
    cat << 'EOF' > /etc/rots/rots.conf
node_id = 1
listen = 0.0.0.0:9001
rpc_addr = 127.0.0.1:8545
data_dir = /var/lib/rots/data
validator_key = /var/lib/rots/validator_1.key
committee_file = /var/lib/rots/committee.txt
block_time_secs = 4
EOF
fi

cd /var/lib/rots
if [ ! -f "/var/lib/rots/committee.txt" ]; then
    if [ -f "$SCRIPT_DIR/committee.txt" ]; then
        cp "$SCRIPT_DIR/committee.txt" /var/lib/rots/committee.txt
    elif [ "${ROTS_SINGLE_NODE_DEV:-0}" = "1" ]; then
        echo ">> Inicializando comité local de pruebas (4 nodos BFT, ROTS_SINGLE_NODE_DEV=1)..."
        TMP_INIT="/var/lib/rots/cluster_init_tmp"
        rm -rf "$TMP_INIT"
        (umask 077; ROTS_CLUSTER_LOCAL=1 /usr/local/bin/rots-node cluster-init 4 "$TMP_INIT" 9001)
        cp "$TMP_INIT/committee.txt" /var/lib/rots/committee.txt
        install -m 600 "$TMP_INIT/node1/validator.key" /var/lib/rots/validator_1.key
        rm -rf "$TMP_INIT"
    else
        echo "[!] Error: Falta /var/lib/rots/committee.txt oficial de la red."
        echo "    Copia el committee.txt oficial a /var/lib/rots/committee.txt antes de desplegar"
        echo "    (o ejecuta con ROTS_SINGLE_NODE_DEV=1 para un nodo de pruebas aislado)."
        exit 1
    fi
fi

# AUD17-M09 / AUD18-M03: Generar secreto Bearer para el RPC local si aún no existe (fail-closed, 64 hex)
if [ ! -f /etc/rots/rots.env ]; then
    if command -v openssl >/dev/null 2>&1; then
        ROTS_RPC_TOKEN="$(openssl rand -hex 32)"
    else
        ROTS_RPC_TOKEN="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
    fi
    if [[ ! "$ROTS_RPC_TOKEN" =~ ^[0-9a-fA-F]{64}$ ]]; then
        echo "[!] Error: No se pudo generar un token Bearer válido de 64 caracteres hexadecimales para /etc/rots/rots.env."
        exit 1
    fi
    (umask 077; printf 'ROTS_RPC_AUTH_TOKEN=%s\n' "$ROTS_RPC_TOKEN" > /etc/rots/rots.env)
    unset ROTS_RPC_TOKEN
fi
chown root:rots /etc/rots/rots.env
chmod 640 /etc/rots/rots.env

# INFRA-03 / M-20 / AUD10-A11: Permisos estrictos (600 claves, 700 directorios de datos, /etc/rots solo lectura para usuario rots)
chmod 600 /var/lib/rots/*.key 2>/dev/null || true
chmod 700 /var/lib/rots /var/lib/rots/data
chown -R rots:rots /var/lib/rots
chown -R root:rots /etc/rots
chmod 750 /etc/rots
chmod 640 /etc/rots/rots.conf
chmod 640 /etc/rots/rots.env

# 8. Configurar demonio Systemd endurecido como usuario no privilegiado (INFRA-02 / M-20)
echo ">> [6/6] Configurando demonio de Systemd para ejecución 24/7..."
cat << 'EOF' > /etc/systemd/system/rots-node.service
[Unit]
Description=ROTS Network Validator Daemon (Post-Quantum BFT)
After=network.target

[Service]
Type=simple
User=rots
Group=rots
WorkingDirectory=/var/lib/rots
EnvironmentFile=/etc/rots/rots.env
ExecStart=/usr/local/bin/rots-node start /etc/rots/rots.conf
Restart=always
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/rots

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable rots-node
systemctl restart rots-node

echo ""
echo "=============================================================================="
echo "   ¡NODO ROTS DESPLEGADO EXITOSAMENTE Y CORRIENDO EN SEGUNDO PLANO!           "
echo "=============================================================================="
echo "• Estado del servicio:    systemctl status rots-node"
echo "• Ver registros en vivo:  journalctl -u rots-node -f"
echo "• Puerto P2P de red:      9001 (TCP)"
echo "• Puerto RPC JSON:        127.0.0.1:8545 (local, protegido por token Bearer en /etc/rots/rots.env)"
echo "=============================================================================="
