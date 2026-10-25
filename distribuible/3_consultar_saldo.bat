@echo off
title ROTS — Consultar Saldo en la Red
echo ==============================================================================
echo                      CONSULTA DE SALDO DE BILLETERA
echo ==============================================================================
echo.
set /p ADDR="Ingresa tu direccion Hash512 (128 caracteres): "
set /p RPC="Ingresa la URL del nodo RPC [Presiona Enter para 127.0.0.1:8545]: "

if "%RPC%"=="" (
    set RPC=http://127.0.0.1:8545
)

echo.
echo Consultando balance en %RPC%...
echo.

curl -s -X POST %RPC% -H "Content-Type: application/json" -d "{\"jsonrpc\":\"2.0\",\"method\":\"rots_getBalance\",\"params\":[\"%ADDR%\"],\"id\":1}"
echo.
echo.
pause
