$ErrorActionPreference = "Stop"

Write-Host "=============================================================================="
Write-Host "       COPIA DE SEGURIDAD (BACKUP) DE LA BASE DE DATOS DE ORACLE CLOUD"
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

$backupDir = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) "backups_locales"
if (-not (Test-Path -LiteralPath $backupDir)) {
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
}

$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$destFile = Join-Path $backupDir "backup_rots_$timestamp.tar.gz"

Write-Host ""
Write-Host ">> [1/1] Transmitiendo respaldo comprimido directamente por SSH sin archivos temporales en /tmp..."
$sshArgs = @("-i", $claveSsh, "-o", "StrictHostKeyChecking=accept-new", "--", "$sshUser@$ipOracle", "sudo systemctl stop rots-node && sudo tar -czf - -C /var/lib/rots data; rc=`$?; sudo systemctl start rots-node; exit `$rc")
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = "ssh"
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.Arguments = ($sshArgs | ForEach-Object { '"' + ($_ -replace '"', '\"') + '"' }) -join ' '

$proc = [System.Diagnostics.Process]::Start($psi)
$fs = [System.IO.File]::OpenWrite($destFile)
try {
    $proc.StandardOutput.BaseStream.CopyTo($fs)
} finally {
    $fs.Close()
}
$proc.WaitForExit()
if ($proc.ExitCode -ne 0) {
    Remove-Item -LiteralPath $destFile -ErrorAction SilentlyContinue
    Write-Error "[!] Error ejecutando ssh (codigo $($proc.ExitCode))."
    exit $proc.ExitCode
}

Write-Host ""
Write-Host "=============================================================================="
Write-Host " COPIA DE SEGURIDAD COMPLETADA EXITOSAMENTE!"
Write-Host " Archivo guardado en: $destFile"
Write-Host "=============================================================================="
Read-Host "Presiona Enter para salir"
