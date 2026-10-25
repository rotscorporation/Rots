@echo off
title ROTS Network — Nodo Validador y Minado
echo ==============================================================================
echo        ROTS NETWORK — NODO VALIDADOR Y MINADO EN TIEMPO REAL
echo ==============================================================================
echo.
if exist rots-node-actualizado.exe (
    move /y rots-node-actualizado.exe rots-node.exe >nul 2>&1
)
echo Iniciando demonio de validacion HotStuff BFT...
echo   • Criptografia: ML-DSA-87 + Falcon-1024 (NIST Nivel 5)
echo   • Tiempo de Bloque: 5 segundos
echo   • RPC JSON-RPC: http://127.0.0.1:8545
echo   • Puerto Consenso P2P: 0.0.0.0:9001
echo.
echo ==============================================================================
echo.

rots-node.exe start rots.conf

pause
