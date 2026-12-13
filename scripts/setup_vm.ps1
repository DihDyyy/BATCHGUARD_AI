<#
.SYNOPSIS
    Initialize the isolated VMware Guest experimentation environment at C:\BATCHGUARD_AI.
.DESCRIPTION
    Creates the required VMware directory structure on local disk, verifies Python 3.11,
    creates an independent ML virtual environment (C:\BATCHGUARD_AI\.venv_ml), installs
    training libraries, and validates ML package imports.
.EXAMPLE
    .\setup_vm.ps1
.EXAMPLE
    .\setup_vm.ps1 -SharedSourcePath "\\vmware-host\Shared Folders\BATCHGUARD_AI"
#>
[CmdletBinding()]
param(
    [string]$VmRoot = "C:\BATCHGUARD_AI",
    [string]$SharedSourcePath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Step([string]$Message) {
    Write-Host "`n[BATCHGUARD VM] $Message" -ForegroundColor Cyan
}

function Assert-LastExitCode([string]$Context) {
    if ($LASTEXITCODE -ne 0) {
        throw "$Context failed with exit code $LASTEXITCODE."
    }
}

try {
    if ($VmRoot.StartsWith("\\")) {
        throw "VmRoot must be on the VMware Guest local disk (e.g. C:\BATCHGUARD_AI), never a network/Shared Folder path."
    }

    # 1. Create required VM directory tree
    Write-Step "Creating VMware Guest directory structure at $VmRoot..."
    $dirs = @(
        "$VmRoot\project",
        "$VmRoot\data\raw",
        "$VmRoot\data\processed",
        "$VmRoot\data\train",
        "$VmRoot\data\validation",
        "$VmRoot\data\test",
        "$VmRoot\training_runs",
        "$VmRoot\models\svm",
        "$VmRoot\models\random_forest",
        "$VmRoot\models\lightgbm",
        "$VmRoot\reports\metrics",
        "$VmRoot\reports\confusion_matrix",
        "$VmRoot\reports\evaluation",
        "$VmRoot\logs"
    )
    foreach ($d in $dirs) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }
    Write-Host "[OK] Directory structure ready." -ForegroundColor Green

    # Optional initial copy from VMware Shared Folder into local project\
    if (-not [string]::IsNullOrWhiteSpace($SharedSourcePath)) {
        if (-not (Test-Path $SharedSourcePath)) {
            throw "SharedSourcePath '$SharedSourcePath' is not accessible."
        }
        Write-Step "Copying source code from Shared Folder into $VmRoot\project..."
        & robocopy $SharedSourcePath "$VmRoot\project" /MIR /R:2 /W:2 /NP /XD .venv node_modules __pycache__ .git
        if ($LASTEXITCODE -gt 7) {
            throw "Robocopy from Shared Folder failed with exit code $LASTEXITCODE."
        }
    }

    # 2. Check Python 3.11
    Write-Step "Checking Python 3.11 inside VMware Guest..."
    $pyCmd = $null
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.11 --version 2>$null
        if ($LASTEXITCODE -eq 0) {
            $pyCmd = @("py", "-3.11")
        }
    }
    if (-not $pyCmd) {
        if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
            throw "Python 3.11 is not installed inside VMware Guest."
        }
        $ver = & python --version 2>&1
        if ($ver -notmatch "Python 3\.11\.") {
            throw "Detected '$ver', but Python 3.11 is required for reproducible training."
        }
        $pyCmd = @("python")
    }

    # 3. Create independent VM virtual environment
    $venvDir = Join-Path $VmRoot ".venv_ml"
    $venvPython = Join-Path $venvDir "Scripts\python.exe"
    if (-not (Test-Path $venvPython)) {
        Write-Step "Creating independent VM Python virtual environment at $venvDir..."
        if ($pyCmd.Length -eq 2) {
            & $pyCmd[0] $pyCmd[1] -m venv $venvDir
        } else {
            & $pyCmd[0] -m venv $venvDir
        }
        Assert-LastExitCode "Creating VM virtual environment"
    }

    # 4. Install ML dependencies
    $reqMlFile = Join-Path $VmRoot "project\backend\requirements-ml.txt"
    Write-Step "Installing ML training dependencies..."
    & $venvPython -m pip install --upgrade pip
    Assert-LastExitCode "Upgrading pip in VM venv"

    if (Test-Path $reqMlFile) {
        & $venvPython -m pip install -r $reqMlFile
        Assert-LastExitCode "Installing requirements-ml.txt"
    } else {
        Write-Warning "File '$reqMlFile' not found yet. Sync source into '$VmRoot\project' first, then re-run setup_vm.ps1."
        exit 0
    }

    # 5. Verify ML runtime capability
    Write-Step "Verifying ML library imports inside VM virtual environment..."
    $verifyScript = @'
import sklearn, lightgbm, pandas, numpy, joblib, matplotlib, seaborn
print('scikit-learn:', sklearn.__version__)
print('lightgbm:', lightgbm.__version__)
print('pandas:', pandas.__version__)
print('numpy:', numpy.__version__)
print('joblib:', joblib.__version__)
print('matplotlib:', matplotlib.__version__)
print('seaborn:', seaborn.__version__)
'@
    & $venvPython -c $verifyScript
    Assert-LastExitCode "Verifying ML library imports"

    Write-Host "`n[OK] VMware ML environment is ready at $VmRoot." -ForegroundColor Green
} catch {
    Write-Error "VM setup failed: $_"
    exit 1
}
