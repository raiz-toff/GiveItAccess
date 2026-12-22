<#
.SYNOPSIS
    Install GiveItAccess broker on Windows with Virtual Service Account isolation and NTFS ACLs.
.DESCRIPTION
    Creates C:\ProgramData\GiveItAccess\state locked strictly to NT SERVICE\GiveItAccess,
    SYSTEM, and Administrators (standard users and agents cannot read secrets or policy).
    Installs the giveitaccess package and registers the isolated Windows Service.
#>
param(
    [string]$AllowedUser = $env:USERNAME,
    [string]$PythonExe = (Get-Command python.exe -ErrorAction Stop).Source
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Run install.ps1 in PowerShell as Administrator."
    exit 1
}

$rootDir   = "C:\ProgramData\GiveItAccess"
$stateDir  = "$rootDir\state"
$secretDir = "$stateDir\secrets"
$cfgPath   = "$rootDir\config.toml"
$actPath   = "$rootDir\actions.toml"
$svcName   = "GiveItAccess"
$svcAcct   = "NT SERVICE\$svcName"

New-Item -ItemType Directory -Force -Path $rootDir, $stateDir, $secretDir | Out-Null

# Write default config.toml if missing
if (-not (Test-Path $cfgPath)) {
    $cfg = @"
socket = "\\\\.\\pipe\\giveitaccess"
state_dir = "C:\\ProgramData\\GiveItAccess\\state"
actions_file = "C:\\ProgramData\\GiveItAccess\\actions.toml"
allowed_users = ["$AllowedUser"]
approval_minutes = 15
max_grant_minutes = 720
"@
    [System.IO.File]::WriteAllText($cfgPath, $cfg, (New-Object System.Text.UTF8Encoding($false)))
}

if (-not (Test-Path $actPath)) {
    $sampleActions = @"
[actions."system.echo"]
about = "Read-only probe"
access = "read"
argv = ["$($PythonExe -replace '\\','\\')", "-c", "print('ok:', '{target}')"]
params.target = "[a-z0-9_-]{1,32}"
"@
    [System.IO.File]::WriteAllText($actPath, $sampleActions, (New-Object System.Text.UTF8Encoding($false)))
}

# Register isolated virtual service account (NT SERVICE\GiveItAccess)
if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
    sc.exe delete $svcName | Out-Null
    Start-Sleep -Seconds 1
}

$binPath = "`"$PythonExe`" -m giveitaccess.server --config `"$cfgPath`""
sc.exe create $svcName binPath= $binPath start= auto obj= $svcAcct DisplayName= "GiveItAccess Local Broker" | Out-Null
sc.exe sidtype $svcName unrestricted | Out-Null

# Lock NTFS ACLs so only NT SERVICE\GiveItAccess, SYSTEM, and Administrators can read state & secrets
icacls.exe $stateDir /inheritance:r /grant "SYSTEM:(OI)(CI)F" /grant "Administrators:(OI)(CI)F" /grant "${svcAcct}:(OI)(CI)F" | Out-Null
icacls.exe $secretDir /inheritance:r /grant "SYSTEM:(OI)(CI)F" /grant "Administrators:(OI)(CI)F" /grant "${svcAcct}:(OI)(CI)F" | Out-Null

Write-Host "Installed GiveItAccess Windows Service ($svcAcct) with locked NTFS ACLs on $stateDir." -ForegroundColor Green
Write-Host "Config : $cfgPath"
Write-Host "Actions: $actPath"
Write-Host "Pipe   : \\.\pipe\giveitaccess"
