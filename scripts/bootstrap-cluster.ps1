<#
.SYNOPSIS
    Script de inicialización de clúster distribuido de 4 nodos validadores para Rots (Windows).
.DESCRIPTION
    Genera pares de claves post-cuánticas (ML-DSA-87), descriptor de comité de consenso BFT,
    bloque Génesis compartido y archivos de configuración para cada uno de los 4 nodos.
#>

$ErrorActionPreference = "Stop"

Write-Host "[Rots] Inicializador de Clúster Distribuido (PowerShell)" -ForegroundColor Cyan
Write-Host "--------------------------------------------------------------------------------"

$ClusterDir = Join-Path $PSScriptRoot "..\cluster"

# Ejecutar el comando nativo cluster-init de rots-node
Write-Host ">> Compilando y ejecutando generador de clúster..." -ForegroundColor Yellow
cargo run --locked -p rots-node -- cluster-init 4 $ClusterDir 9001
if ($LASTEXITCODE -ne 0) {
    Write-Error "Error al ejecutar cluster-init (código de salida: $LASTEXITCODE)"
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host "¡Clúster inicializado con éxito!" -ForegroundColor Green
Write-Host "--------------------------------------------------------------------------------"
Write-Host "Directorios generados en: $ClusterDir"
Write-Host "  • Node 1 (Líder Inicial): ./cluster/node1 (Puerto 9001)"
Write-Host "  • Node 2 (Validador):     ./cluster/node2 (Puerto 9002)"
Write-Host "  • Node 3 (Validador):     ./cluster/node3 (Puerto 9003)"
Write-Host "  • Node 4 (Validador):     ./cluster/node4 (Puerto 9004)"
Write-Host "--------------------------------------------------------------------------------"
Write-Host "Para iniciar el clúster con Docker Compose:" -ForegroundColor Cyan
Write-Host '  $env:ROTS_RPC_AUTH_TOKEN = "<token_aleatorio_seguro>"'
Write-Host "  docker compose up -d"
Write-Host ""
Write-Host "Para iniciar un nodo de forma nativa en PowerShell:" -ForegroundColor Cyan
Write-Host "  cargo run -p rots-node -- start ./cluster/node1/rots.conf"
Write-Host "--------------------------------------------------------------------------------"
