@echo off
title ROTS - Lanzador de Clúster (10 Nodos)
echo ==============================================================================
echo                LANZANDO CLUSTER DE 10 NODOS ROTS EN LOCALHOST
echo ==============================================================================
echo.
echo Iniciando nodos validadores en paralelo...
echo.

start "ROTS - Validador 1 [P2P: 9001 | RPC: 8545]" cmd /k "rots-node.exe start ./cluster/node1/rots.conf"
start "ROTS - Validador 2 [P2P: 9002 | RPC: 8546]" cmd /k "rots-node.exe start ./cluster/node2/rots.conf"
start "ROTS - Validador 3 [P2P: 9003 | RPC: 8547]" cmd /k "rots-node.exe start ./cluster/node3/rots.conf"
start "ROTS - Validador 4 [P2P: 9004 | RPC: 8548]" cmd /k "rots-node.exe start ./cluster/node4/rots.conf"
start "ROTS - Validador 5 [P2P: 9005 | RPC: 8549]" cmd /k "rots-node.exe start ./cluster/node5/rots.conf"
start "ROTS - Validador 6 [P2P: 9006 | RPC: 8550]" cmd /k "rots-node.exe start ./cluster/node6/rots.conf"
start "ROTS - Validador 7 [P2P: 9007 | RPC: 8551]" cmd /k "rots-node.exe start ./cluster/node7/rots.conf"
start "ROTS - Validador 8 [P2P: 9008 | RPC: 8552]" cmd /k "rots-node.exe start ./cluster/node8/rots.conf"
start "ROTS - Validador 9 [P2P: 9009 | RPC: 8553]" cmd /k "rots-node.exe start ./cluster/node9/rots.conf"
start "ROTS - Validador 10 [P2P: 9010 | RPC: 8554]" cmd /k "rots-node.exe start ./cluster/node10/rots.conf"

echo.
echo ==============================================================================
echo  Los 10 nodos estan corriendo en ventanas independientes.
echo  Se conectaran entre si por TCP, formaran quorum y comenzaran a minar bloques.
echo  Puedes cerrar hasta 3 ventanas de nodos y la red SEGUIRA FUNCIONANDO.
echo ==============================================================================
