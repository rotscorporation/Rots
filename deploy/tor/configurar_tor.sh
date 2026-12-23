#!/usr/bin/env bash
# ==============================================================================
# INSTALADOR Y CONFIGURADOR AUTOMÁTICO DE TOR ONION SERVICE V3 PARA ROTS
# Compatible con Ubuntu 22.04 / 24.04 LTS y Debian 11 / 12
# ==============================================================================

set -euo pipefail

echo "=============================================================================="
echo "          CONFIGURACIÓN DE NODO SOBERANO ROTS SOBRE LA RED TOR"
echo "=============================================================================="

if [ "$EUID" -ne 0 ]; then
    echo "[!] Por favor ejecuta este script con permisos de superusuario (sudo)."
    exit 1
fi

echo "[1/4] Actualizando repositorios e instalando Tor..."
apt-get update -y
apt-get install -y tor

echo "[2/4] Configurando servicio oculto Onion v3 para ROTS..."
TOR_SERVICE_DIR="/var/lib/tor/rots_service"
mkdir -p "$TOR_SERVICE_DIR"
chown -R debian-tor:debian-tor "$TOR_SERVICE_DIR" 2>/dev/null || chown -R tor:tor "$TOR_SERVICE_DIR" 2>/dev/null || true
chmod 700 "$TOR_SERVICE_DIR"

TORRC_FILE="/etc/tor/torrc"

# Evitar duplicaciones si ya fue configurado
if ! grep -q "HiddenServiceDir /var/lib/tor/rots_service" "$TORRC_FILE"; then
    cat <<EOF >> "$TORRC_FILE"

# === ROTS SOBERANO ONION SERVICE V3 ===
SOCKSPort 127.0.0.1:9050
HiddenServiceDir /var/lib/tor/rots_service/
HiddenServiceVersion 3
HiddenServicePort 9001 127.0.0.1:9001
EOF
    echo "  -> Reglas agregadas exitosamente a $TORRC_FILE"
else
    echo "  -> Las reglas de Rots ya existen en $TORRC_FILE"
fi

echo "[3/4] Reiniciando y habilitando demonio de Tor..."
systemctl restart tor
systemctl enable tor

echo "[4/4] Esperando generación de la dirección criptográfica Onion v3..."
sleep 3

HOSTNAME_FILE="$TOR_SERVICE_DIR/hostname"
if [ -f "$HOSTNAME_FILE" ]; then
    ONION_ADDR=$(cat "$HOSTNAME_FILE")
    echo ""
    echo "=============================================================================="
    echo "  ¡ÉXITO! TU NODO ROTS YA TIENE IDENTIDAD SOBERANA EN LA RED TOR"
    echo "=============================================================================="
    echo "  Dirección Onion: $ONION_ADDR"
    echo ""
    echo "  Consenso P2P HotStuff BFT disponible en:"
    echo "    • $ONION_ADDR:9001"
    echo "    (Para conectar otros validadores, añade en su rots.conf: peer = $ONION_ADDR:9001)"
    echo ""
    echo "  API JSON-RPC protegida localmente en 127.0.0.1:8545 (INFRA-01)."
    echo "  Solo el puerto P2P 9001 está expuesto a través del servicio oculto Tor."
    echo ""
    echo "  Para enviar transacciones desde la billetera CLI de forma local:"
    echo "    rots-node wallet send ./mi_billetera.rots <DESTINO> <MONTO>  # usa 127.0.0.1:8545 por defecto y solicita contraseña por prompt interactivo"
    echo "=============================================================================="
else
    echo "[!] Advertencia: No se encontró $HOSTNAME_FILE todavía. Verifica con: sudo cat /var/lib/tor/rots_service/hostname"
fi
