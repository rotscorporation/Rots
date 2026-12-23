@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0descargar_backup_de_oracle.ps1"
exit /b %ERRORLEVEL%
