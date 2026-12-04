@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
title ROTS — Consultar Saldo en la Red
echo ==============================================================================
echo                      CONSULTA DE SALDO DE BILLETERA
echo ==============================================================================
echo.
set "ADDR="
set "RPC="
set /p "ADDR=Ingresa tu direccion Hash512 (128 caracteres hex): "
set /p "RPC=Ingresa la URL del nodo RPC [Presiona Enter para http://127.0.0.1:8545]: "

if "!RPC!"=="" set "RPC=http://127.0.0.1:8545"

echo(!ADDR!| findstr /r /c:"^[0-9a-fA-F][0-9a-fA-F]*$" >nul
if errorlevel 1 (
    echo [!] Error: La direccion debe ser hexadecimal valida.
    pause
    exit /b 1
)

echo.
echo Consultando balance en !RPC!...
echo.

powershell -NoProfile -Command "$body = @{ jsonrpc = '2.0'; method = 'rots_getBalance'; params = @($env:ADDR); id = 1 } | ConvertTo-Json -Compress; Invoke-RestMethod -Method Post -Uri $env:RPC -ContentType 'application/json' -Body $body | ConvertTo-Json -Depth 6"
echo.
pause
