@echo off
cd /d "%~dp0"
title ROTS - Red Descentralizada P2P y Servicios Soberanos sobre Tor (.onion)
echo ==============================================================================
echo        ROTS NETWORK — VALIDACION P2P Y BFT SOBERANA EN LA RED TOR
echo ==============================================================================
echo.
echo Rots implementa soporte nativo para nodos pares (.onion v3) via SOCKS5:
echo.
echo   [+] 100%% SOBERANO: Sin depender de Cloudflare, AWS ni dominios centralizados.
echo   [+] ANONIMATO TOTAL: Tu direccion IP publica nunca queda expuesta.
echo   [+] CRUZA CUALQUIER ROUTER (NAT): No necesitas abrir puertos ni tener IP fija.
echo   [+] TOLERANCIA BFT REAL: Si un nodo se desconecta o apaga, los demas nodos
echo       continuan sellando bloques mientras se mantenga el quorum (> 2/3).
echo   [+] CADENCIA DE 4 SEGUNDOS: Calibrada para la latencia criptografica de Tor.
echo.
echo ==============================================================================
echo VERIFICANDO CONEXION LOCAL CON TOR...
echo ==============================================================================
powershell -Command "$p9050 = Test-NetConnection -ComputerName 127.0.0.1 -Port 9050 -InformationLevel Quiet; $p9150 = Test-NetConnection -ComputerName 127.0.0.1 -Port 9150 -InformationLevel Quiet; if ($p9050) { Write-Host '[OK] Tor detectado en puerto 9050 (Demonio Tor de sistema)' -ForegroundColor Green } elseif ($p9150) { Write-Host '[OK] Tor detectado en puerto 9150 (Tor Browser activo)' -ForegroundColor Green } else { Write-Host '[!] No se detecto cliente Tor local en puertos 9050 ni 9150.' -ForegroundColor Yellow; Write-Host '    Para conectar a nodos .onion remotos, abre Tor Browser o instala Tor.' -ForegroundColor Yellow }"
echo.
echo ==============================================================================
echo COMO CONECTARTE A OTROS VALIDADORES POR TOR (.ONION):
echo ==============================================================================
echo 1. PROVISION 100%% AUTOMATICA:
echo    - Ya no necesitas configurar archivos 'torrc' ni rutas complejas.
echo    - Solo ten Tor Browser abierto (o ejecuta 1_iniciar_nodo_validador.bat).
echo    - Tu nodo detecta la cookie de Tor, genera su direccion .onion v3
echo      y la intercambia con otros nodos por P2P PEX (sin servidor central).
echo.
echo 2. DESCUBRIMIENTO P2P DESCENTRALIZADO:
echo    - Por defecto, rots-node opera 100%% P2P usando PEX (GetPeers/PeersList)
echo      y peers.db sin depender de ningun servidor HTTP ni Cloudflare.
echo    - Portal informativo, descarga y emision: https://rots-rotscorporation.pages.dev
echo.
echo 3. CONEXION DIRECTA POR .ONION O IP:
echo    Si deseas conectar directamente con otro nodo:
echo      peer = rotsval2abcdefghijklmnopqrstuvwxyz0123456789.onion:9001
echo.
echo 4. COMITE DE CONSENSO BFT:
echo    - Minado Soberano (1 nodo): usa './committee_soberano.txt' (Quorum 1/1).
echo    - Red Distribuida: comparte la clave publica de 'validator.key'
echo      con los miembros del comite en './committee.txt'.
echo    - Con 4 validadores: Quorum = 3 votos (tolera 1 nodo caido).
echo    - Con 10 validadores: Quorum = 7 votos (tolera 3 nodos caidos).
echo.
echo ==============================================================================
echo Consulta la documentacion tecnica en: deploy\tor\GUIA_TOR_SOBERANO.md
echo ==============================================================================
echo.
pause
