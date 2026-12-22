<#
.SYNOPSIS
    Uninstall GiveItAccess Windows Service.
#>
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Run uninstall.ps1 in PowerShell as Administrator."
    exit 1
}

$svcName = "GiveItAccess"
if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
    sc.exe delete $svcName | Out-Null
    Write-Host "Removed Windows Service '$svcName'." -ForegroundColor Green
} else {
    Write-Host "Service '$svcName' is not installed." -ForegroundColor Yellow
}
