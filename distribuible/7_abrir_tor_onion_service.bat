@echo off
title ROTS - Servicio Oculto Soberano en Tor (.onion)
echo ==============================================================================
echo        ROTS NETWORK — NODO SOBERANO EN LA RED TOR (ONION SERVICE V3)
echo ==============================================================================
echo.
echo Este servicio expone tu nodo ROTS (127.0.0.1:8545) a traves de la red TOR:
echo.
echo   [+] 100%% SOBERANO: Sin depender de Cloudflare ni de ninguna empresa.
echo   [+] ANONIMATO ABSOLUTO: Tu IP jamas queda expuesta a internet.
echo   [+] SIN ABRIR PUERTOS: Atraviesa cualquier router y cortafuegos.
echo   [+] CADENCIA DE CONSENSO: Calibrada a 5 segundos por bloque para Tor.
echo.
echo ==============================================================================
echo INSTRUCCIONES DE USO:
echo ==============================================================================
echo 1. Si tienes instalado Tor (o Tor Browser abierto):
echo    El proxy SOCKS5 local estara escuchando en 127.0.0.1:9050 o 127.0.0.1:9150.
echo.
echo 2. Para consultar tu nodo o transferir tokens via Tor con la billetera CLI:
echo    rots-node.exe wallet send ./mi_billetera.rots [DESTINO] [MONTO] [PASS] http://TU_DIRECCION.onion
echo.
echo 3. Para conectarte desde la app visual:
echo    Abre app_billetera.html en el navegador Brave (con Tor) o en Tor Browser
echo    y pega tu direccion .onion en el campo Endpoint RPC.
echo.
echo Para servidores Linux, consulta la guia completa en:
echo   deploy\tor\GUIA_TOR_SOBERANO.md
echo ==============================================================================
echo.
pause
