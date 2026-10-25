@echo off
title ROTS - Descargar Copia de Seguridad desde Oracle Cloud
echo ==============================================================================
echo        COPIA DE SEGURIDAD (BACKUP) DE LA BASE DE DATOS DE ORACLE CLOUD
echo ==============================================================================
echo.
echo Este script se conectara por SSH a tu servidor en Oracle Cloud, comprimira
echo la carpeta /var/lib/rots/data de forma segura y la descargara a tu PC.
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

set CLAVE_SSH=%CLAVE_SSH:"=%

echo.
echo Selecciona el usuario del sistema:
echo   [1] opc (Predeterminado para Oracle Linux)
echo   [2] ubuntu (Predeterminado para Ubuntu)
set /p USER_CHOICE="Elige opcion [1 o 2, por defecto 1]: "
set SSH_USER=opc
if "%USER_CHOICE%"=="2" set SSH_USER=ubuntu

:: Carpeta de backups en la raiz de Rots
set "BACKUP_DIR=%~dp0..\..\backups_locales"
if not exist "%BACKUP_DIR%" mkdir "%BACKUP_DIR%"

:: Obtener fecha y hora en formato YYYYMMDD_HHMMSS
for /f "tokens=2 delims==" %%I in ('wmic os get localdatetime /value') do set LDT=%%I
set TIMESTAMP=%LDT:~0,8%_%LDT:~8,6%
if "%TIMESTAMP%"=="" set TIMESTAMP=%DATE:/=-%_%TIME::=-%

set NOMBRE_ARCHIVO=backup_rots_%TIMESTAMP%.tar.gz

echo.
echo >> [1/2] Creando archivo comprimido en el servidor (/tmp/%NOMBRE_ARCHIVO%)...
ssh -i "%CLAVE_SSH%" -o StrictHostKeyChecking=no %SSH_USER%@%IP_ORACLE% "sudo tar -czf /tmp/%NOMBRE_ARCHIVO% -C /var/lib/rots data"

echo.
echo >> [2/2] Descargando archivo a tu PC (%BACKUP_DIR%\%NOMBRE_ARCHIVO%)...
scp -i "%CLAVE_SSH%" %SSH_USER%@%IP_ORACLE%:/tmp/%NOMBRE_ARCHIVO% "%BACKUP_DIR%\%NOMBRE_ARCHIVO%"

:: Limpiar temporal del servidor
ssh -i "%CLAVE_SSH%" %SSH_USER%@%IP_ORACLE% "sudo rm -f /tmp/%NOMBRE_ARCHIVO%"

echo.
echo ==============================================================================
echo  ¡COPIA DE SEGURIDAD COMPLETADA EXITOSAMENTE!
echo  Archivo guardado en: backups_locales\%NOMBRE_ARCHIVO%
echo ==============================================================================
pause
