<#
.SYNOPSIS
    Import trained ML model bundles exported from VMware into Host models/ with
    metadata and SHA-256 verification, then update models/registry.json.
.DESCRIPTION
    Expects each exported model directory under -SourceExportDir to contain a
    metadata.json file specifying model_id, model_name, model_type, version,
    feature_schema_version, model_file, and sha256. Aborts on hash mismatch.
.EXAMPLE
    .\scripts\sync_models_from_vm.ps1 -SourceExportDir "E:\VM_Shared\exported_models" -SetActive
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SourceExportDir,
    [string]$HostProjectRoot = "E:\BATCHGUARD_AI",
    [switch]$SetActive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    if (-not (Test-Path $SourceExportDir)) {
        throw "SourceExportDir '$SourceExportDir' does not exist."
    }

    $modelsRoot = Join-Path $HostProjectRoot "models"
    $registryPath = Join-Path $modelsRoot "registry.json"
    New-Item -ItemType Directory -Path $modelsRoot -Force | Out-Null

    if (Test-Path $registryPath) {
        $registry = Get-Content -Path $registryPath -Raw -Encoding UTF8 | ConvertFrom-Json
    } else {
        $registry = [PSCustomObject]@{
            schema_version  = "1.0.0"
            active_model_id = $null
            updated_at      = $null
            models          = @()
        }
    }

    $metadataFiles = Get-ChildItem -Path $SourceExportDir -Filter "metadata.json" -Recurse
    if (-not $metadataFiles -or $metadataFiles.Count -eq 0) {
        throw "No metadata.json files found in '$SourceExportDir'. Nothing to import."
    }

    $requiredFields = @(
        "model_id",
        "model_name",
        "model_type",
        "version",
        "feature_schema_version",
        "model_file",
        "sha256"
    )

    $existingModels = @($registry.models)
    $importedIds = @()

    foreach ($metaFile in $metadataFiles) {
        Write-Host "`n[VERIFY] Inspecting $($metaFile.FullName)..." -ForegroundColor Cyan
        $meta = Get-Content -Path $metaFile.FullName -Raw -Encoding UTF8 | ConvertFrom-Json

        foreach ($field in $requiredFields) {
            if (-not ($meta.PSObject.Properties.Name -contains $field) -or [string]::IsNullOrWhiteSpace([string]$meta.$field)) {
                throw "Metadata file '$($metaFile.FullName)' is missing required field '$field'."
            }
        }

        $sourceModelFile = Join-Path $metaFile.DirectoryName $meta.model_file
        if (-not (Test-Path $sourceModelFile)) {
            throw "Referenced model artifact not found: $sourceModelFile"
        }

        $actualHash = (Get-FileHash -Path $sourceModelFile -Algorithm SHA256).Hash.ToLowerInvariant()
        $expectedHash = ([string]$meta.sha256).Trim().ToLowerInvariant()

        if ($actualHash -ne $expectedHash) {
            throw "SHA-256 mismatch for '$sourceModelFile'! Expected: $expectedHash, Actual: $actualHash"
        }
        Write-Host "[OK] SHA-256 verified: $actualHash" -ForegroundColor Green

        $destDir = Join-Path $modelsRoot (Join-Path $meta.model_type $meta.version)
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null

        $destModelFile = Join-Path $destDir $meta.model_file
        $destMetaFile = Join-Path $destDir "metadata.json"
        Copy-Item -Path $sourceModelFile -Destination $destModelFile -Force
        Copy-Item -Path $metaFile.FullName -Destination $destMetaFile -Force

        $entry = [PSCustomObject]@{
            model_id               = $meta.model_id
            model_name             = $meta.model_name
            model_type             = $meta.model_type
            version                = $meta.version
            feature_schema_version = $meta.feature_schema_version
            sha256                 = $actualHash
            relative_path          = "$($meta.model_type)/$($meta.version)/$($meta.model_file)"
            synced_at              = (Get-Date).ToUniversalTime().ToString("o")
        }

        $existingModels = @($existingModels | Where-Object { $_.model_id -ne $meta.model_id }) + $entry
        $importedIds += $meta.model_id
        Write-Host "[IMPORTED] $($meta.model_id) -> $destModelFile" -ForegroundColor Green
    }

    $registry.models = $existingModels
    $registry.updated_at = (Get-Date).ToUniversalTime().ToString("o")
    if ($SetActive -and $importedIds.Count -gt 0) {
        $registry.active_model_id = $importedIds[-1]
        Write-Host "[ACTIVE] Active model updated to: $($registry.active_model_id)" -ForegroundColor Yellow
    }

    $jsonOut = $registry | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($registryPath, $jsonOut, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "`n[OK] Model registry updated at $registryPath ($($importedIds.Count) model(s) imported)." -ForegroundColor Green
} catch {
    Write-Error "Model sync failed: $_"
    exit 1
}
