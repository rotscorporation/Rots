@echo off
title ROTS - Envio de Tokens Post-Cuanticos
echo ==============================================================================
echo            ROTS NETWORK - TRANSFERENCIA SOBERANA DE TOKENS
echo ==============================================================================
echo.
echo Este asistente cargara tu billetera cifrada, firmara la transaccion usando
echo criptografia post-cuantica (ML-DSA-87 + Falcon-1024) y la difundira a la red.
echo.

set /p WALLET_NAME="Ingresa el nombre o archivo de tu billetera (ej: Allianz.rots o mi_billetera.rots): "
if "%WALLET_NAME%"=="" set WALLET_NAME=mi_billetera.rots

if not exist "%WALLET_NAME%" (
    if exist "%WALLET_NAME%.rots" (
        set WALLET_NAME=%WALLET_NAME%.rots
    ) else (
        echo [!] Error: No se encontro el archivo de billetera "%WALLET_NAME%".
        echo     Asegurate de haber creado la billetera primero con el script 3.
        echo.
        pause
        exit /b 1
    )
)

echo.
set /p RECIPIENT="Ingresa la direccion destino (Hash512 de 128 caracteres hex): "
if "%RECIPIENT%"=="" (
    echo [!] Error: La direccion de destino no puede estar vacia.
    pause
    exit /b 1
)

echo.
set /p AMOUNT="Ingresa la cantidad de tokens ROTS a enviar (ej: 10.5): "
if "%AMOUNT%"=="" (
    echo [!] Error: Debes ingresar un monto valido.
    pause
    exit /b 1
)

echo.
echo Presiona Enter para que se te solicite la contrasena de forma segura:
echo.
rots-node.exe wallet send ./%WALLET_NAME% %RECIPIENT% %AMOUNT%

echo.
echo ==============================================================================
echo Proceso finalizado. Puedes consultar el saldo y los bloques en la app visual.
echo ==============================================================================
pause
