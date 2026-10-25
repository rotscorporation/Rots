@echo off
title ROTS - Subir Proyecto a Oracle Cloud
echo ==============================================================================
echo             ASISTENTE PARA SUBIR ROTS A TU SERVIDOR ORACLE CLOUD
echo ==============================================================================
echo.
echo Este asistente subira el codigo fuente y los scripts de instalacion a tu
echo servidor virtual mediante SCP seguro (incluido en Windows).
echo.

set /p IP_ORACLE="1. Ingresa la IP publica de tu servidor Oracle Cloud: "
if "%IP_ORACLE%"=="" (
    echo [!] Error: Debes ingresar la IP del servidor.
    pause
    exit /b 1
)

set /p CLAVE_SSH="2. Arrastra aqui tu archivo de clave privada SSH (.key o .pem): "
if "%CLAVE_SSH%"=="" (
    echo [!] Error: Debes especificar la ruta de tu clave SSH.
    pause
    exit /b 1
)

:: Limpiar comillas si el usuario arrastro el archivo
set CLAVE_SSH=%CLAVE_SSH:"=%

:: Preguntar o autodetectar usuario (opc para Oracle Linux, ubuntu para Ubuntu)
echo.
echo Selecciona el usuario del sistema:
echo   [1] opc (Predeterminado para Oracle Linux)
echo   [2] ubuntu (Predeterminado para Ubuntu)
set /p USER_CHOICE="Elige opcion [1 o 2, por defecto 1]: "
set SSH_USER=opc
if "%USER_CHOICE%"=="2" set SSH_USER=ubuntu

:: Obtener la ruta raiz de Rots (dos niveles arriba de deploy\oracle)
set "ROTS_DIR=%~dp0..\.."

echo.
echo Conectando y subiendo archivos a %SSH_USER%@%IP_ORACLE%...
echo Por favor espera unos momentos...
echo.

ssh -i "%CLAVE_SSH%" -o StrictHostKeyChecking=no %SSH_USER%@%IP_ORACLE% "mkdir -p ~/rots_deploy"

scp -i "%CLAVE_SSH%" -r "%ROTS_DIR%" %SSH_USER%@%IP_ORACLE%:~/rots_deploy/
scp -i "%CLAVE_SSH%" "%~dp0instalar_servidor.sh" %SSH_USER%@%IP_ORACLE%:~/rots_deploy/
scp -i "%CLAVE_SSH%" "%~dp0rots.conf" %SSH_USER%@%IP_ORACLE%:~/rots_deploy/

echo.
echo ==============================================================================
echo Archivos subidos con exito a ~/rots_deploy en el servidor.
echo.
echo Ahora conectate a tu servidor ejecutando:
echo   ssh -i "%CLAVE_SSH%" %SSH_USER%@%IP_ORACLE%
echo.
echo Y dentro del servidor ejecuta:
echo   cd ~/rots_deploy
echo   sudo bash instalar_servidor.sh
echo ==============================================================================
pause
