$ErrorActionPreference = "Stop"

Write-Host "=============================================================================="
Write-Host "             ASISTENTE PARA SUBIR ROTS A TU SERVIDOR ORACLE CLOUD"
Write-Host "=============================================================================="
Write-Host ""

$ipOracle = (Read-Host "1. Ingresa la IP publica de tu servidor Oracle Cloud").Trim()
if ($ipOracle -notmatch '^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$') {
    Write-Error "[!] IP invalida. Debe ser una direccion IPv4 canonica (ej. 203.0.113.10)."
    exit 1
}

$claveSsh = (Read-Host "2. Arrastra o escribe la ruta a tu clave privada SSH (.key o .pem)").Trim().Trim('"')
if ([string]::IsNullOrWhiteSpace($claveSsh) -or -not (Test-Path -LiteralPath $claveSsh -PathType Leaf)) {
    Write-Error "[!] Archivo de clave SSH no encontrado: $claveSsh"
    exit 1
}

Write-Host ""
Write-Host "Selecciona el usuario del sistema:"
Write-Host "  [1] opc (Predeterminado para Oracle Linux)"
Write-Host "  [2] ubuntu (Predeterminado para Ubuntu)"
$userChoice = (Read-Host "Elige opcion [1 o 2, por defecto 1]").Trim()
$sshUser = if ($userChoice -eq "2") { "ubuntu" } else { "opc" }

$rotsDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$remote = "$sshUser@$ipOracle"

Write-Host ""
Write-Host "Subiendo unicamente Cargo.toml, Cargo.lock y crates/ (sin claves ni backups locales)..."
& ssh -i $claveSsh -o StrictHostKeyChecking=accept-new -- $remote "mkdir -p ~/rots_deploy/Rots"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& scp -i $claveSsh -- (Join-Path $rotsDir "Cargo.toml") (Join-Path $rotsDir "Cargo.lock") "${remote}:~/rots_deploy/Rots/"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& scp -i $claveSsh -r -- (Join-Path $rotsDir "crates") "${remote}:~/rots_deploy/Rots/"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& scp -i $claveSsh -- (Join-Path $PSScriptRoot "instalar_servidor.sh") (Join-Path $PSScriptRoot "rots.conf") "${remote}:~/rots_deploy/"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "=============================================================================="
Write-Host " Archivos subidos con exito a ~/rots_deploy en Oracle Cloud."
Write-Host " Conectate con: ssh -i `"$claveSsh`" $remote"
Write-Host " Y ejecuta:     cd ~/rots_deploy && sudo bash instalar_servidor.sh"
Write-Host "=============================================================================="
Read-Host "Presiona Enter para salir"
