<#
.SYNOPSIS
    One-click launcher for BatchGuard AI Backend & Frontend on Windows Host (E:\BATCHGUARD_AI).
.EXAMPLE
    .\scripts\start_host_app.ps1
#>
[CmdletBinding()]
param(
    [string]$ProjectRoot = "E:\BATCHGUARD_AI"
)

$ErrorActionPreference = "Stop"
$backendDir = Join-Path $ProjectRoot "backend"
$frontendDir = Join-Path $ProjectRoot "frontend"
$venvPy = Join-Path $backendDir ".venv\Scripts\python.exe"

if (-not (Test-Path $venvPy)) {
    throw "Host virtual environment not found at $venvPy. Run .\scripts\setup_host.ps1 first."
}

Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "Set-Location '$backendDir'; & '$venvPy' -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"
)

Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "Set-Location '$frontendDir'; npm.cmd run dev"
)

Write-Host "[BATCHGUARD HOST] Started Backend (http://127.0.0.1:8000/docs) and Frontend (http://127.0.0.1:5173)." -ForegroundColor Green
