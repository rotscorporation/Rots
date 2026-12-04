@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
title ROTS - Creador de Billetera Post-Cuantica
echo ==============================================================================
echo           CREACION DE BILLETERA SOBERANA CIFRADA (ARGON2ID + PQC)
echo ==============================================================================
echo.
set "NOMBRE="
set /p "NOMBRE=Ingresa el nombre del archivo de la billetera (ej: mi_billetera): "
if "!NOMBRE!"=="" set "NOMBRE=mi_billetera"

echo(!NOMBRE!| findstr /r /c:"^[A-Za-z0-9_-][A-Za-z0-9_-]*$" >nul
if errorlevel 1 (
    echo [!] Error: Usa solo letras, numeros, guion o guion bajo en el nombre.
    pause
    exit /b 1
)

echo.
echo Creando billetera con esquema Hibrido Dual (ML-DSA-87 + Falcon-1024)...
"%~dp0rots-node.exe" wallet create "./!NOMBRE!.rots" hybrid
echo.
pause
