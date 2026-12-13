<#
.SYNOPSIS
    Evaluate trained ML models inside VMware Guest (C:\BATCHGUARD_AI) and export
    real metrics (JSON, CSV) and Confusion Matrices.
.EXAMPLE
    .\evaluate.ps1 -ModelPath "C:\BATCHGUARD_AI\models\lightgbm\v1.0.0\model.joblib"
#>
[CmdletBinding()]
param(
    [string]$VmRoot = "C:\BATCHGUARD_AI",
    [string]$ModelPath = "",
    [string]$TestDataDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    if ($VmRoot.StartsWith("\\")) {
        throw "Refusing to evaluate from a UNC / Shared Folder path. Use local VM disk (C:\BATCHGUARD_AI)."
    }

    if ([string]::IsNullOrWhiteSpace($TestDataDir)) {
        $TestDataDir = Join-Path $VmRoot "data\test"
    }

    $venvPython = Join-Path $VmRoot ".venv_ml\Scripts\python.exe"
    $projectBackend = Join-Path $VmRoot "project\backend"
    $evalModule = Join-Path $projectBackend "app\ml\evaluate_pipeline.py"
    $logDir = Join-Path $VmRoot "logs"
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null

    if (-not (Test-Path $venvPython)) {
        throw "VM virtual environment not found at '$venvPython'. Run setup_vm.ps1 first."
    }

    if (-not (Test-Path $evalModule)) {
        throw "Evaluation pipeline module '$evalModule' is not yet implemented (scheduled for Phase 4). No mock evaluation will be run."
    }

    if (-not [string]::IsNullOrWhiteSpace($ModelPath) -and -not (Test-Path $ModelPath)) {
        throw "Specified ModelPath does not exist: $ModelPath"
    }

    if (-not (Test-Path $TestDataDir)) {
        throw "TestDataDir does not exist: $TestDataDir"
    }

    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $logFile = Join-Path $logDir "evaluate_$timestamp.log"

    Write-Host "[EVALUATE] Running evaluation pipeline..." -ForegroundColor Cyan
    Write-Host "[EVALUATE] Logging output to: $logFile"

    Push-Location $projectBackend
    try {
        $env:LOKY_MAX_CPU_COUNT = "2"
        $evalArgs = @("-m", "app.ml.evaluate_pipeline", "--vm-root", $VmRoot, "--test-dir", $TestDataDir)
        if (-not [string]::IsNullOrWhiteSpace($ModelPath)) {
            $evalArgs += @("--model-path", $ModelPath)
        }
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $venvPython @evalArgs 2>&1 | Tee-Object -FilePath $logFile
            $pyExit = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevPref
        }
        if ($pyExit -ne 0) {
            throw "Evaluation pipeline exited with code $pyExit."
        }
    } finally {
        Pop-Location
    }

    Write-Host "[OK] Evaluation completed. Reports saved under $VmRoot\reports\." -ForegroundColor Green
} catch {
    Write-Error "Evaluation failed: $_"
    exit 1
}
