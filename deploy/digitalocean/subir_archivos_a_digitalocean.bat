@echo off
title ROTS - Subir Proyecto a DigitalOcean
echo ==============================================================================
echo             ASISTENTE PARA SUBIR ROTS A TU SERVIDOR DIGITALOCEAN
echo ==============================================================================
echo.
echo Este asistente subira el codigo fuente y los scripts de instalacion a tu
echo Droplet (servidor virtual) de DigitalOcean mediante SCP seguro.
echo.

set /p IP_DROPLET="1. Ingresa la IP publica de tu Droplet de DigitalOcean: "
if "%IP_DROPLET%"=="" (
    echo [!] Error: Debes ingresar la IP del servidor.
    pause
    exit /b 1
)

echo.
echo Como te vas a autenticar?
echo   [1] Con Contrasena de root
echo   [2] Con Clave privada SSH (.key o .pem)
set /p AUTH_CHOICE="Elige opcion [1 o 2, por defecto 1]: "

set "ROTS_DIR=%~dp0..\.."

if "%AUTH_CHOICE%"=="2" (
    set /p CLAVE_SSH="Arrastra aqui tu archivo de clave SSH (.key): "
    set CLAVE_SSH=%CLAVE_SSH:"=%
    echo.
    echo Conectando con clave a root@%IP_DROPLET%...
    ssh -i "%CLAVE_SSH%" -o StrictHostKeyChecking=no root@%IP_DROPLET% "mkdir -p ~/rots_deploy"
    scp -i "%CLAVE_SSH%" -r "%ROTS_DIR%" root@%IP_DROPLET%:~/rots_deploy/
    scp -i "%CLAVE_SSH%" "%~dp0instalar_servidor.sh" root@%IP_DROPLET%:~/rots_deploy/
    scp -i "%CLAVE_SSH%" "%~dp0rots.conf" root@%IP_DROPLET%:~/rots_deploy/
) else (
    echo.
    echo Conectando con contrasena a root@%IP_DROPLET%...
    echo (Se te solicitara la contrasena de root que creaste en DigitalOcean)
    ssh -o StrictHostKeyChecking=no root@%IP_DROPLET% "mkdir -p ~/rots_deploy"
    scp -r "%ROTS_DIR%" root@%IP_DROPLET%:~/rots_deploy/
    scp "%~dp0instalar_servidor.sh" root@%IP_DROPLET%:~/rots_deploy/
    scp "%~dp0rots.conf" root@%IP_DROPLET%:~/rots_deploy/
)

echo.
echo ==============================================================================
echo Archivos subidos con exito a ~/rots_deploy en DigitalOcean.
echo.
echo Ahora conectate a tu servidor ejecutando:
if "%AUTH_CHOICE%"=="2" (
    echo   ssh -i "%CLAVE_SSH%" root@%IP_DROPLET%
) else (
    echo   ssh root@%IP_DROPLET%
)
echo.
echo Y dentro del servidor ejecuta:
echo   cd ~/rots_deploy
echo   bash instalar_servidor.sh
echo ==============================================================================
pause
