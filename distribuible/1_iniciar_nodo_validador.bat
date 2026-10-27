@echo off
setlocal enabledelayedexpansion
title ROTS Network — Nodo Validador y Minado
echo ==============================================================================
echo        ROTS NETWORK — NODO VALIDADOR Y MINADO EN TIEMPO REAL
echo ==============================================================================
echo.

REM 1. Comprobar si Tor ya esta escuchando en el puerto de control (9151 Tor Browser o 9051 Daemon)
netstat -ano | findstr ":9151" >nul
if "%ERRORLEVEL%"=="0" (
    echo [OK] Tor Browser detectado y activo en el puerto 9151.
    goto :tor_ready
)

netstat -ano | findstr ":9051" >nul
if "%ERRORLEVEL%"=="0" (
    echo [OK] Demonio Tor de sistema detectado y activo en el puerto 9051.
    goto :tor_ready
)

echo [!] Tor no esta activo en este momento.
echo [*] Buscando instalacion de Tor Browser para auto-arranque...

set "TOR_EXE="
if exist "%USERPROFILE%\Desktop\Tor Browser\Browser\firefox.exe" set "TOR_EXE=%USERPROFILE%\Desktop\Tor Browser\Browser\firefox.exe"
if not defined TOR_EXE if exist "%USERPROFILE%\OneDrive\Desktop\Tor Browser\Browser\firefox.exe" set "TOR_EXE=%USERPROFILE%\OneDrive\Desktop\Tor Browser\Browser\firefox.exe"
if not defined TOR_EXE if exist "%LOCALAPPDATA%\Tor Browser\Browser\firefox.exe" set "TOR_EXE=%LOCALAPPDATA%\Tor Browser\Browser\firefox.exe"
if not defined TOR_EXE if exist "C:\Program Files\Tor Browser\Browser\firefox.exe" set "TOR_EXE=C:\Program Files\Tor Browser\Browser\firefox.exe"
if not defined TOR_EXE if exist "C:\Program Files (x86)\Tor Browser\Browser\firefox.exe" set "TOR_EXE=C:\Program Files (x86)\Tor Browser\Browser\firefox.exe"

if defined TOR_EXE (
    echo [OK] Tor Browser encontrado en: "!TOR_EXE!"
    echo [*] Iniciando Tor Browser automaticamente...
    start "" "!TOR_EXE!"
    echo [*] Aguardando 5 segundos para el establecimiento de los circuitos Tor...
    timeout /t 5 /nobreak >nul
    echo [OK] Circuitos listos.
) else (
    echo.
    echo [AVISO] Tor Browser no fue detectado en las rutas comunes.
    echo         El nodo funcionara normalmente en modo P2P directo (IP/LAN),
    echo         pero para participar con direccion anonima .onion se recomienda
    echo         instalar Tor Browser desde: https://www.torproject.org/download/
    echo.
)

:tor_ready
echo.
echo ==============================================================================
echo BILLETERA DE RECOMPENSAS DE MINADO (COINBASE)
echo ==============================================================================
echo ¿Donde deseas que se depositen los ROTS minados por cada bloque sellado?
echo   • Presiona ENTER directamente para usar la Billetera del Nodo Validador.
echo   • O pega la direccion de tu billetera (Hash512 de 128 caracteres).
echo.
set "CUSTOM_REWARD="
set /p CUSTOM_REWARD="Ingresa direccion de destino [ENTER = Validador]: "

if not "!CUSTOM_REWARD!"=="" (
    echo [OK] Recompensas de minado dirigidas a: !CUSTOM_REWARD!
    set "START_ARGS=rots.conf !CUSTOM_REWARD!"
) else (
    echo [OK] Recompensas de minado dirigidas a la Billetera del Nodo Validador.
    set "START_ARGS=rots.conf"
)

echo.
echo Iniciando demonio de validacion HotStuff BFT...
echo   • Criptografia: ML-DSA-87 + Falcon-1024 (NIST Nivel 5)
echo   • Tiempo de Bloque: 5 segundos
echo   • RPC JSON-RPC: http://127.0.0.1:8545
echo   • Puerto Consenso P2P: 0.0.0.0:9001
echo.
echo ==============================================================================
echo.

rots-node.exe start !START_ARGS!

pause
