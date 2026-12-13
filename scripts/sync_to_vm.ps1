<#
.SYNOPSIS
    Synchronize official BatchGuard AI source code from Host (E:\BATCHGUARD_AI)
    to a VMware Shared Folder staging directory.
.DESCRIPTION
    Excludes virtual environments, node_modules, datasets, cache files, SQLite
    databases, secrets (.env), and logs. Never overwrites VMware training data.
    Writes a timestamped sync log.
.EXAMPLE
    .\scripts\sync_to_vm.ps1 -SharedFolderPath "E:\VM_Shared\BATCHGUARD_AI_SRC"
#>
[CmdletBinding()]
param(
    [string]$SourceRoot = "E:\BATCHGUARD_AI",
    [string]$SharedFolderPath = $env:BATCHGUARD_VM_SHARED_FOLDER,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    if (-not (Test-Path $SourceRoot)) {
        throw "Source directory '$SourceRoot' does not exist."
    }

    if ([string]::IsNullOrWhiteSpace($SharedFolderPath)) {
        throw "SharedFolderPath is required. Pass -SharedFolderPath <path> or set `$env:BATCHGUARD_VM_SHARED_FOLDER."
    }

    $resolvedSource = (Resolve-Path $SourceRoot).Path
    if (-not (Test-Path $SharedFolderPath)) {
        New-Item -ItemType Directory -Path $SharedFolderPath -Force | Out-Null
    }
    $resolvedDest = (Resolve-Path $SharedFolderPath).Path

    if ($resolvedDest -eq $resolvedSource) {
        throw "Destination SharedFolderPath cannot be identical to SourceRoot."
    }

    $logDir = Join-Path $SourceRoot "backend\logs"
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $logFile = Join-Path $logDir "sync_to_vm_$timestamp.log"

    $excludeDirs = @(
        ".venv",
        ".venv_ml",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".git",
        "dist",
        "build",
        "logs",
        "data",
        "datasets",
        "training_runs",
        "reports"
    )

    $excludeFiles = @(
        ".env",
        "*.db",
        "*.sqlite",
        "*.sqlite3",
        "*.pyc",
        "*.pyo",
        "*.tmp",
        "*.log"
    )

    $robocopyArgs = @(
        $resolvedSource,
        $resolvedDest,
        "/MIR",
        "/R:2",
        "/W:2",
        "/NFL",
        "/NDL",
        "/NP",
        "/XD"
    ) + $excludeDirs + @("/XF") + $excludeFiles + @("/LOG:$logFile")

    if ($DryRun) {
        $robocopyArgs += "/L"
        Write-Host "[DRY RUN] Simulating sync from '$resolvedSource' to '$resolvedDest'..." -ForegroundColor Yellow
    } else {
        Write-Host "[SYNC] Syncing source code from '$resolvedSource' to '$resolvedDest'..." -ForegroundColor Cyan
    }

    & robocopy @robocopyArgs
    $rc = $LASTEXITCODE

    # Robocopy exit codes 0-7 indicate success (with varying copy/mismatch info)
    if ($rc -gt 7) {
        throw "Robocopy failed with exit code $rc. Inspect log: $logFile"
    }

    Write-Host "[OK] Synchronization finished (Robocopy exit code: $rc)." -ForegroundColor Green
    Write-Host "Log saved to: $logFile"
    Write-Host "REMINDER: Inside VMware Guest, copy from Shared Folder into C:\BATCHGUARD_AI\project before training." -ForegroundColor Yellow
} catch {
    Write-Error "Sync to VM failed: $_"
    exit 1
}
