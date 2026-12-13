# Host & VMware Setup Guide

## Part A: Windows Host (`E:\BATCHGUARD_AI`)

### Prerequisites
- Windows 10/11 (64-bit)
- Python 3.11 (64-bit, accessible via `py -3.11`)
- Node.js 18+ and npm

### Setup Commands (PowerShell)
```powershell
Set-Location E:\BATCHGUARD_AI
.\scripts\setup_host.ps1
```

### Configuration (`.env`)
Copy `configs\.env.example` to `E:\BATCHGUARD_AI\.env` when configuring LLM credentials or VMware Shared Folder paths:
```powershell
Copy-Item E:\BATCHGUARD_AI\configs\.env.example E:\BATCHGUARD_AI\.env
```
Never commit `.env` to Git.

---

## Part B: VMware Windows Guest (`C:\BATCHGUARD_AI`)

### 1. Sync Official Source from Host to Shared Folder
Run on **Host**:
```powershell
Set-Location E:\BATCHGUARD_AI
.\scripts\sync_to_vm.ps1 -SharedFolderPath "<HOST_SHARED_FOLDER_PATH>"
```

### 2. Provision VMware Local Workspace
Run inside **VMware Guest** (as normal user in PowerShell):
```powershell
# Copy setup_vm.ps1 from Shared Folder or run directly with -SharedSourcePath
& "\\vmware-host\Shared Folders\<SHARE_NAME>\scripts\setup_vm.ps1" `
    -VmRoot "C:\BATCHGUARD_AI" `
    -SharedSourcePath "\\vmware-host\Shared Folders\<SHARE_NAME>"
```

### 3. Training & Evaluation (Phase 4+, inside VMware Guest)
```powershell
Set-Location C:\BATCHGUARD_AI\project
.\scripts\train.ps1 -VmRoot "C:\BATCHGUARD_AI" -ModelType all
.\scripts\evaluate.ps1 -VmRoot "C:\BATCHGUARD_AI"
```

### 4. Sync Verified Models Back to Host (Phase 4+, on Host)
```powershell
Set-Location E:\BATCHGUARD_AI
.\scripts\sync_models_from_vm.ps1 -SourceExportDir "<HOST_SHARED_FOLDER_EXPORT_DIR>" -SetActive
```
