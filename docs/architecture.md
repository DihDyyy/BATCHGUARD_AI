# BatchGuard AI — System Architecture

## 1. High-Level Architecture

BatchGuard AI separates **application development / real-time static inference (Windows Host)** from **dataset handling and ML experimentation (VMware Windows Guest)**:

```text
+-------------------------------------------------------+
|              WINDOWS HOST (E:\BATCHGUARD_AI)          |
|                                                       |
|  [React + TS SaaS UI] ---> [FastAPI REST API]         |
|                                 |                     |
|         +-----------------------+------------------+  |
|         |                       |                  |  |
|  [Static Analysis]     [Feature Extractor]   [LangGraph ReAct Agent]
|   (Non-executing)       (Schema-versioned)     (8 Tool Callers)
|                                 |                  |  |
|                          [ML Inference] <----------+  |
|                       (Synced models/registry.json)   |
|                                 |                     |
|                          [SQLite Database]            |
+-------------------------------------------------------+
               |  sync_to_vm.ps1        ^  sync_models_from_vm.ps1
               v  (Source only)         |  (Verified SHA-256 + metadata)
+-------------------------------------------------------+
|          VMWARE WINDOWS GUEST (C:\BATCHGUARD_AI)      |
|                                                       |
|  project/  <--- copied from Shared Folder             |
|  data/     (raw, processed, train, validation, test)  |
|  .venv_ml/ (isolated Python 3.11 ML environment)      |
|  models/   (svm, random_forest, lightgbm)             |
|  reports/  (metrics, confusion_matrix, evaluation)    |
+-------------------------------------------------------+
```

## 2. Core Modules

1. **Core & Security (`backend/app/core/`)**:
   - Centralized YAML + environment settings (`BATCHGUARD_*`).
   - Strict input validation: `.bat`/`.cmd` extension whitelist, max file size, null-byte rejection, encoding validation, SHA-256 hashing, path-traversal filename sanitization.
   - Zero execution policy: uploaded scripts are processed purely as read-only bytes/text.
2. **Database (`backend/app/database/`)**:
   - SQLAlchemy ORM with SQLite (`analysis_records`, `model_registry`, `audit_logs`).
3. **Static Analysis Engine (`backend/app/static_analysis/` — Phase 2)**:
   - Contextual multi-indicator inspection with line-level evidence and risk scoring.
4. **Feature Extraction & ML (`backend/app/features/`, `backend/app/ml/` — Phase 4)**:
   - Shared versioned feature schema to prevent train/inference skew.
   - Experimental comparison across TF-IDF + SVM, Random Forest, and LightGBM.
5. **ReAct AI Agent (`backend/app/agent/`, `backend/app/tools/` — Phase 5)**:
   - Provider-agnostic LLM configuration.
   - Prompt-injection isolation: untrusted Batch file content is never injected into System Prompts; LLM cannot fabricate or modify tool evidence.
