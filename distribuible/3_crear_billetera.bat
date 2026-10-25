@echo off
title ROTS - Creador de Billetera Post-Cuántica
echo ==============================================================================
echo           CREACION DE BILLETERA SOBERANA CIFRADA (ARGON2ID + PQC)
echo ==============================================================================
echo.
set /p NOMBRE="Ingresa el nombre del archivo de la billetera (ej: mi_billetera): "
if "%NOMBRE%"=="" set NOMBRE=mi_billetera

echo.
echo Creando billetera con esquema Hibrido Dual (ML-DSA-87 + Falcon-1024)...
rots-node.exe wallet create ./%NOMBRE%.rots hybrid
echo.
pause
