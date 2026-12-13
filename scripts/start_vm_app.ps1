<#
.SYNOPSIS
    One-click launcher for BatchGuard AI Backend & Frontend inside VMware Guest (C:\BATCHGUARD_AI).
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File C:\BATCHGUARD_AI\project\scripts\start_vm_app.ps1
#>
[CmdletBinding()]
param(
    [string]$VmRoot = "C:\BATCHGUARD_AI"
)

$ErrorActionPreference = "Stop"
$backendDir = Join-Path $VmRoot "project\backend"
$frontendDir = Join-Path $VmRoot "project\frontend"
$venvPy = Join-Path $VmRoot ".venv_ml\Scripts\python.exe"
$nodeDir = Join-Path $VmRoot "nodejs"

if (-not (Test-Path $venvPy)) {
    throw "VM virtual environment not found at $venvPy."
}

Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "Set-Location '$backendDir'; & '$venvPy' -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"
)

Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "`$env:Path='$nodeDir;' + `$env:Path; Set-Location '$frontendDir'; npm.cmd run dev"
)

Write-Host "[BATCHGUARD VM] Started Backend (http://127.0.0.1:8000/docs) and Frontend (http://127.0.0.1:5173)." -ForegroundColor Green
