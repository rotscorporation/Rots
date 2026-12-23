@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0subir_archivos_a_digitalocean.ps1"
exit /b %ERRORLEVEL%
