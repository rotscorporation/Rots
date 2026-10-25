@echo off
title ROTS - Inicializador de Clúster (10 Nodos BFT)
echo ==============================================================================
echo        INICIALIZADOR DE CLUSTER ROTS (10 NODOS - TOLERANCIA A 3 CAIDAS)
echo ==============================================================================
echo.
echo Generando claves militares post-cuanticas, genesis y configuraciones...
echo.
rots-node.exe cluster-init 10 ./cluster 9001
echo.
echo ==============================================================================
echo  Listo! Se han generado las 10 identidades en la carpeta 'cluster'.
echo  Ahora ejecuta '2_arrancar_cluster_10_nodos.bat' para ponerlos en marcha.
echo ==============================================================================
pause
