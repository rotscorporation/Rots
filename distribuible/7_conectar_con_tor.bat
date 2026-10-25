@echo off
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
echo   [+] CADENCIA DE 5 SEGUNDOS: Calibrada para la latencia criptografica de Tor.
echo.
echo ==============================================================================
echo VERIFICANDO CONEXION LOCAL CON TOR...
echo ==============================================================================
powershell -Command "$p9050 = Test-NetConnection -ComputerName 127.0.0.1 -Port 9050 -InformationLevel Quiet; $p9150 = Test-NetConnection -ComputerName 127.0.0.1 -Port 9150 -InformationLevel Quiet; if ($p9050) { Write-Host '[OK] Tor detectado en puerto 9050 (Demonio Tor de sistema)' -ForegroundColor Green } elseif ($p9150) { Write-Host '[OK] Tor detectado en puerto 9150 (Tor Browser activo)' -ForegroundColor Green } else { Write-Host '[!] No se detecto cliente Tor local en puertos 9050 ni 9150.' -ForegroundColor Yellow; Write-Host '    Para conectar a nodos .onion remotos, abre Tor Browser o instala Tor.' -ForegroundColor Yellow }"
echo.
echo ==============================================================================
echo COMO CONECTARTE A OTROS VALIDADORES POR TOR (.ONION):
echo ==============================================================================
echo 1. Obtener la direccion .onion de tu nodo:
echo    - En Linux (VPS o PC): ejecuta 'sudo bash deploy/tor/configurar_tor.sh'
echo      El script crea tu HiddenService y te da tu direccion:
echo      Ejemplo: rotsval1abcdef...xyz.onion
echo.
echo    - En Windows: En el archivo 'torrc' de tu instalacion de Tor, agrega:
echo        SOCKSPort 127.0.0.1:9050
echo        HiddenServiceDir C:\tor\rots_service\
echo        HiddenServiceVersion 3
echo        HiddenServicePort 9001 127.0.0.1:9001
echo        HiddenServicePort 8545 127.0.0.1:8545
echo      Al reiniciar Tor, tu direccion aparecera en 'C:\tor\rots_service\hostname'.
echo.
echo 2. Agregar los peers en 'rots.conf':
echo    Abre 'rots.conf' y pon las direcciones de los otros validadores:
echo      peer = rotsval2abcdefghijklmnopqrstuvwxyz0123456789.onion:9001
echo      peer = rotsval3abcdefghijklmnopqrstuvwxyz0123456789.onion:9001
echo.
echo 3. Sincronizar el comite en 'committee.txt':
echo    Cada validador copia su clave publica (de 'validator.key') y la anota
echo    en 'committee.txt' de todos los nodos.
echo    - Con 1 validador: Quorum = 1 voto (minado individual soberano).
echo    - Con 4 validadores: Quorum = 3 votos (tolera 1 nodo caido).
echo    - Con 10 validadores: Quorum = 7 votos (tolera 3 nodos caidos).
echo.
echo ==============================================================================
echo Consulta la documentacion tecnica en: deploy\tor\GUIA_TOR_SOBERANO.md
echo ==============================================================================
echo.
pause
