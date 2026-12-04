@echo off
setlocal
cd /d "%~dp0"
title ROTS Network — Cluster Testnet (4 Nodos Validadores BFT)
echo ==============================================================================
echo        ROTS NETWORK — CLUSTER TESTNET MULTI-NODO (4 VALIDADORES BFT)
echo ==============================================================================
echo.

if not exist "%~dp0cluster\node1\validator.key" (
    echo [*] Generando claves unicas locales para el cluster testnet de 4 nodos...
    "%~dp0rots-node.exe" cluster-init 4 "%~dp0cluster" 9001
    if errorlevel 1 (
        echo [!] Error inicializando el cluster local.
        pause
        exit /b 1
    )
)

echo Iniciando 4 nodos validadores redundantes en terminales independientes...
echo Tolerancia a fallos: N = 4 (3f + 1), tolera f = 1 servidor bizantino o caido.
echo.
echo   • Nodo 1: P2P 0.0.0.0:9001  ^|  RPC http://127.0.0.1:8545
echo   • Nodo 2: P2P 0.0.0.0:9002  ^|  RPC http://127.0.0.1:8546
echo   • Nodo 3: P2P 0.0.0.0:9003  ^|  RPC http://127.0.0.1:8547
echo   • Nodo 4: P2P 0.0.0.0:9004  ^|  RPC http://127.0.0.1:8548
echo.
echo Cadencia de Consenso: 4 segundos por bloque
echo Poda Automatica: 31 dias (669.600 bloques) con cabeceras permanentes
echo.

start "ROTS Validador #1 (P2P 9001 - RPC 8545)" cmd /k "cd /d "%~dp0cluster\node1" && "..\..\rots-node.exe" start "rots.conf""
timeout /t 2 /nobreak >nul
start "ROTS Validador #2 (P2P 9002 - RPC 8546)" cmd /k "cd /d "%~dp0cluster\node2" && "..\..\rots-node.exe" start "rots.conf""
timeout /t 1 /nobreak >nul
start "ROTS Validador #3 (P2P 9003 - RPC 8547)" cmd /k "cd /d "%~dp0cluster\node3" && "..\..\rots-node.exe" start "rots.conf""
timeout /t 1 /nobreak >nul
start "ROTS Validador #4 (P2P 9004 - RPC 8548)" cmd /k "cd /d "%~dp0cluster\node4" && "..\..\rots-node.exe" start "rots.conf""

echo.
echo ==============================================================================
echo [OK] Todos los 4 nodos validadores han sido lanzados satisfactoriamente.
echo Puedes verificar la sincronizacion de bloques y consenso BFT en cada ventana.
echo ==============================================================================
echo.
pause
