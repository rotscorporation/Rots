#!/usr/bin/env bash
# Script de inicialización de clúster distribuido de 4 nodos validadores para Rots (Linux/macOS).
# Genera claves post-cuánticas (ML-DSA-87), descriptor de comité de consenso BFT,
# bloque Génesis compartido y archivos de configuración para cada uno de los 4 nodos.

set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CLUSTER_DIR="${ROOT_DIR}/cluster"

echo -e "\033[1;36m[Rots] Inicializador de Clúster Distribuido (Linux/macOS)\033[0m"
echo "--------------------------------------------------------------------------------"

echo -e "\033[1;33m>> Compilando y ejecutando generador de clúster...\033[0m"
cargo run --locked -p rots-node -- cluster-init 4 "${CLUSTER_DIR}" 9001

echo ""
echo -e "\033[1;32m¡Clúster inicializado con éxito!\033[0m"
echo "--------------------------------------------------------------------------------"
echo "Directorios generados en: ${CLUSTER_DIR}"
echo "  • Node 1 (Líder Inicial): ./cluster/node1 (Puerto 9001)"
echo "  • Node 2 (Validador):     ./cluster/node2 (Puerto 9002)"
echo "  • Node 3 (Validador):     ./cluster/node3 (Puerto 9003)"
echo "  • Node 4 (Validador):     ./cluster/node4 (Puerto 9004)"
echo "--------------------------------------------------------------------------------"
echo -e "\033[1;36mPara iniciar el clúster con Docker Compose:\033[0m"
echo "  export ROTS_RPC_AUTH_TOKEN=\"<token_aleatorio_seguro>\""
echo "  docker compose up -d"
echo ""
echo -e "\033[1;36mPara iniciar un nodo de forma nativa:\033[0m"
echo "  cargo run -p rots-node -- start ./cluster/node1/rots.conf"
echo "--------------------------------------------------------------------------------"
