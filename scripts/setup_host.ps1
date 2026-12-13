<#
.SYNOPSIS
    Setup and optionally launch BatchGuard AI on the Windows Host (E:\BATCHGUARD_AI).
.DESCRIPTION
    Checks Python 3.11, Node.js, and npm; creates an isolated Host Python virtual
    environment; installs Backend and Frontend dependencies; and optionally starts
    the FastAPI backend and Vite frontend dev server.
.EXAMPLE
    .\scripts\setup_host.ps1
.EXAMPLE
    .\scripts\setup_host.ps1 -StartServices
#>
[CmdletBinding()]
param(
    [string]$ProjectRoot = "E:\BATCHGUARD_AI",
    [switch]$SkipFrontendInstall,
    [switch]$StartServices
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Step([string]$Message) {
    Write-Host "`n[BATCHGUARD HOST] $Message" -ForegroundColor Cyan
}

function Assert-LastExitCode([string]$Context) {
    if ($LASTEXITCODE -ne 0) {
        throw "$Context failed with exit code $LASTEXITCODE."
    }
}

try {
    Write-Step "Verifying project directory: $ProjectRoot"
    if (-not (Test-Path $ProjectRoot)) {
        throw "Project root '$ProjectRoot' does not exist."
    }

    $backendDir = Join-Path $ProjectRoot "backend"
    $frontendDir = Join-Path $ProjectRoot "frontend"
    $venvDir = Join-Path $backendDir ".venv"
    $venvPython = Join-Path $venvDir "Scripts\python.exe"

    # 1. Check Python 3.11
    Write-Step "Checking Python 3.11 availability..."
    $pyCmd = $null
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.11 --version 2>$null
        if ($LASTEXITCODE -eq 0) {
            $pyCmd = @("py", "-3.11")
        }
    }
    if (-not $pyCmd) {
        $pythonExe = Get-Command python -ErrorAction SilentlyContinue
        if (-not $pythonExe) {
            throw "Python 3.11 not found. Please install Python 3.11 (64-bit) on Host."
        }
        $ver = & python --version 2>&1
        if ($ver -notmatch "Python 3\.11\.") {
            throw "Detected '$ver', but Python 3.11 is required. Install Python 3.11 and retry."
        }
        $pyCmd = @("python")
    }

    # 2. Check Node.js and npm
    Write-Step "Checking Node.js and npm..."
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        throw "Node.js is not installed or not in PATH."
    }
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
        throw "npm is not installed or not in PATH."
    }
    Write-Host "Node.js: $(node --version)"
    Write-Host "npm:     $(npm --version)"

    # 3. Create Host Python venv
    if (-not (Test-Path $venvPython)) {
        Write-Step "Creating isolated Host Python 3.11 virtual environment at $venvDir..."
        if ($pyCmd.Length -eq 2) {
            & $pyCmd[0] $pyCmd[1] -m venv $venvDir
        } else {
            & $pyCmd[0] -m venv $venvDir
        }
        Assert-LastExitCode "Creating Python virtual environment"
    } else {
        Write-Host "Virtual environment already exists at $venvDir" -ForegroundColor Green
    }

    # 4. Install Backend dependencies
    Write-Step "Installing Host Backend dependencies..."
    & $venvPython -m pip install --upgrade pip
    Assert-LastExitCode "Upgrading pip"

    $reqFile = Join-Path $backendDir "requirements.txt"
    if (-not (Test-Path $reqFile)) {
        throw "Missing requirements file: $reqFile"
    }
    & $venvPython -m pip install -r $reqFile
    Assert-LastExitCode "Installing backend requirements"

    # 5. Install Frontend dependencies
    if (-not $SkipFrontendInstall) {
        Write-Step "Installing Frontend dependencies via npm..."
        Push-Location $frontendDir
        try {
            & npm install
            Assert-LastExitCode "npm install"
        } finally {
            Pop-Location
        }
    }

    Write-Host "`n[OK] Host environment setup completed successfully." -ForegroundColor Green

    # 6. Optionally start Backend and Frontend
    if ($StartServices) {
        Write-Step "Launching Backend (port 8000) and Frontend (port 5173) in separate windows..."
        Start-Process powershell -ArgumentList @(
            "-NoExit",
            "-Command",
            "Set-Location '$backendDir'; & '$venvPython' -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"
        )
        Start-Process powershell -ArgumentList @(
            "-NoExit",
            "-Command",
            "Set-Location '$frontendDir'; npm.cmd run dev"
        )
        Write-Host "Backend API Docs: http://127.0.0.1:8000/docs" -ForegroundColor Yellow
        Write-Host "Frontend Console: http://127.0.0.1:5173" -ForegroundColor Yellow
    }
} catch {
    Write-Error "Host setup failed: $_"
    exit 1
}
