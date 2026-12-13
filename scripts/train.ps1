<#
.SYNOPSIS
    Run preprocessing and Machine Learning training pipeline inside VMware Guest (C:\BATCHGUARD_AI).
.DESCRIPTION
    Enforces execution on VMware local disk (never directly on a Shared Folder),
    validates prerequisites, executes the Phase 4 ML training pipeline, and records
    logs, trained models, and real metrics under C:\BATCHGUARD_AI.
.EXAMPLE
    .\train.ps1 -ModelType lightgbm
#>
[CmdletBinding()]
param(
    [string]$VmRoot = "C:\BATCHGUARD_AI",
    [ValidateSet("all", "svm", "random_forest", "lightgbm")]
    [string]$ModelType = "all",
    [int]$RandomSeed = 42
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    if ($VmRoot.StartsWith("\\")) {
        throw "Refusing to train from a UNC / Shared Folder path. Copy project to local disk (C:\BATCHGUARD_AI) first."
    }

    $venvPython = Join-Path $VmRoot ".venv_ml\Scripts\python.exe"
    $projectBackend = Join-Path $VmRoot "project\backend"
    $trainModule = Join-Path $projectBackend "app\ml\train_pipeline.py"
    $dataRawDir = Join-Path $VmRoot "data\raw"
    $logDir = Join-Path $VmRoot "logs"
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null

    if (-not (Test-Path $venvPython)) {
        throw "VM virtual environment not found at '$venvPython'. Run setup_vm.ps1 first."
    }

    if (-not (Test-Path $trainModule)) {
        throw "Training pipeline module '$trainModule' is not yet implemented (scheduled for Phase 4). No mock training will be run."
    }

    if (-not (Test-Path $dataRawDir) -or @(Get-ChildItem -Path $dataRawDir -File -Recurse).Count -eq 0) {
        throw "No dataset files found in '$dataRawDir'. Prepare the Windows Batch dataset before training."
    }

    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $logFile = Join-Path $logDir "train_${ModelType}_$timestamp.log"

    Write-Host "[TRAIN] Starting ML training pipeline (model=$ModelType, seed=$RandomSeed)..." -ForegroundColor Cyan
    Write-Host "[TRAIN] Logging output to: $logFile"

    Push-Location $projectBackend
    try {
        $env:LOKY_MAX_CPU_COUNT = "2"
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $venvPython -m app.ml.train_pipeline `
                --vm-root $VmRoot `
                --model-type $ModelType `
                --seed $RandomSeed 2>&1 | Tee-Object -FilePath $logFile
            $pyExit = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevPref
        }
        if ($pyExit -ne 0) {
            throw "Training pipeline exited with code $pyExit."
        }
    } finally {
        Pop-Location
    }

    Write-Host "[OK] Training pipeline completed. Check models/, training_runs/, and reports/metrics/ under $VmRoot." -ForegroundColor Green
} catch {
    Write-Error "Training failed: $_"
    exit 1
}
