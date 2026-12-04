@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
title ROTS - Envio de Tokens Post-Cuanticos
echo ==============================================================================
echo            ROTS NETWORK - TRANSFERENCIA SOBERANA DE TOKENS
echo ==============================================================================
echo.
echo Este asistente cargara tu billetera cifrada, firmara la transaccion usando
echo criptografia post-cuantica (ML-DSA-87 + Falcon-1024) y la difundira a la red.
echo.

set "WALLET_NAME="
set /p "WALLET_NAME=Ingresa el nombre o archivo de tu billetera (ej: mi_billetera.rots): "
if "!WALLET_NAME!"=="" set "WALLET_NAME=mi_billetera.rots"

echo(!WALLET_NAME!| findstr /r /c:"^[A-Za-z0-9._-][A-Za-z0-9._-]*$" >nul
if errorlevel 1 (
    echo [!] Error: Nombre de archivo de billetera invalido.
    pause
    exit /b 1
)

if not exist "!WALLET_NAME!" (
    if exist "!WALLET_NAME!.rots" (
        set "WALLET_NAME=!WALLET_NAME!.rots"
    ) else (
        echo [!] Error: No se encontro el archivo de billetera "!WALLET_NAME!".
        echo     Asegurate de haber creado la billetera primero con el script 2.
        echo.
        pause
        exit /b 1
    )
)

echo.
set "RECIPIENT="
set /p "RECIPIENT=Ingresa la direccion destino (Hash512 de 128 caracteres hex): "
echo(!RECIPIENT!| findstr /r /c:"^[0-9a-fA-F][0-9a-fA-F]*$" >nul
if errorlevel 1 (
    echo [!] Error: La direccion de destino debe ser hexadecimal valida.
    pause
    exit /b 1
)

echo.
set "AMOUNT="
set /p "AMOUNT=Ingresa la cantidad de tokens ROTS a enviar (ej: 10.5): "
echo(!AMOUNT!| findstr /r /c:"^[0-9][0-9.]*$" >nul
if errorlevel 1 (
    echo [!] Error: Debes ingresar un monto numerico valido.
    pause
    exit /b 1
)

echo.
echo Presiona Enter para que se te solicite la contrasena de forma segura:
echo.
"%~dp0rots-node.exe" wallet send "./!WALLET_NAME!" "!RECIPIENT!" "!AMOUNT!"

echo.
echo ==============================================================================
echo Proceso finalizado. Puedes consultar el saldo y los bloques en la app visual.
echo ==============================================================================
pause
