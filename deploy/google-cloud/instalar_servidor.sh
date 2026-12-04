#!/usr/bin/env bash
# ==============================================================================
# ROTS NETWORK — SCRIPT DE INSTALACIÓN Y DESPLIEGUE EN GOOGLE CLOUD (GCP)
# Soporta: Ubuntu, Debian, Rocky Linux y RHEL (x86_64 y ARM)
# ==============================================================================

set -euo pipefail

echo "=============================================================================="
echo "         INICIANDO INSTALACIÓN DE NODO ROTS EN GOOGLE CLOUD                   "
echo "=============================================================================="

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
    apt-get install -y build-essential curl pkg-config libssl-dev ufw git iptables-persistent
elif command -v dnf >/dev/null 2>&1; then
    dnf groupinstall -y "Development Tools" || true
    dnf install -y gcc gcc-c++ make curl pkgconfig openssl-devel git iptables firewalld || true
fi

# 4. Configuración crítica de Firewall (INFRA-01: Solo puerto P2P 9001 y SSH 22; RPC 8545 queda confinado a 127.0.0.1)
echo ">> [2/6] Configurando cortafuegos local para puerto 9001 (P2P)..."
iptables -I INPUT 6 -p tcp --dport 9001 -m state --state NEW,ESTABLISHED -j ACCEPT 2>/dev/null || true

if command -v netfilter-persistent >/dev/null 2>&1; then
    netfilter-persistent save 2>/dev/null || true
fi

if command -v ufw >/dev/null 2>&1; then
    ufw allow 22/tcp || true
    ufw allow 9001/tcp || true
    ufw --force enable || true
elif command -v firewall-cmd >/dev/null 2>&1; then
    systemctl start firewalld || true
    systemctl enable firewalld || true
    firewall-cmd --permanent --add-port=9001/tcp || true
    firewall-cmd --reload || true
fi

# 5. Instalar Rust si no está presente
echo ">> [3/6] Verificando entorno de compilación Rust..."
if ! command -v cargo >/dev/null 2>&1; then
    echo ">> Instalando Rust toolchain oficial (stable)..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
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

echo ">> [4/6] Compilando rots-node en modo release nativo..."
cd "$ROTS_SRC_DIR"
cargo build --release --locked --bin rots-node

# Instalar binario en /usr/local/bin
cp "$ROTS_SRC_DIR/target/release/rots-node" /usr/local/bin/rots-node
chmod +x /usr/local/bin/rots-node
echo ">> Binario instalado exitosamente en /usr/local/bin/rots-node"

# 7. Crear estructura de datos del sistema y usuario sin privilegios (INFRA-02 / INFRA-03)
echo ">> [5/6] Configurando usuario del sistema 'rots' y directorios en /var/lib/rots..."
id -u rots >/dev/null 2>&1 || useradd -r -s /bin/false -d /var/lib/rots rots || true
mkdir -p /var/lib/rots/data
mkdir -p /etc/rots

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
        echo ">> Inicializando comité local de 1 nodo (ROTS_SINGLE_NODE_DEV=1)..."
        TMP_INIT="/var/lib/rots/cluster_init_tmp"
        rm -rf "$TMP_INIT"
        /usr/local/bin/rots-node cluster-init 1 "$TMP_INIT" 9001
        cp "$TMP_INIT/committee.txt" /var/lib/rots/committee.txt
        cp "$TMP_INIT/node1/validator.key" /var/lib/rots/validator_1.key
        rm -rf "$TMP_INIT"
    else
        echo "[!] Error: Falta /var/lib/rots/committee.txt oficial de la red."
        echo "    Copia el committee.txt oficial a /var/lib/rots/committee.txt antes de desplegar"
        echo "    (o ejecuta con ROTS_SINGLE_NODE_DEV=1 para un nodo de pruebas aislado)."
        exit 1
    fi
fi

# INFRA-03: Permisos estrictos 600 para claves privadas del validador
chmod 600 /var/lib/rots/*.key 2>/dev/null || true
chown -R rots:rots /var/lib/rots /etc/rots

# 8. Configurar demonio Systemd ejecutado como usuario no privilegiado (INFRA-02)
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
ExecStart=/usr/local/bin/rots-node start /etc/rots/rots.conf
Restart=always
RestartSec=3
LimitNOFILE=65535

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
echo "• Puerto RPC JSON:        8545 (HTTP / JSON-RPC)"
echo "=============================================================================="
