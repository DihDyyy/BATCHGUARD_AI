# BATCHGUARD AI

**BatchGuard AI** is a Cybersecurity SaaS analysis platform for researching, detecting, and explaining malware in Windows Batch scripts (`.bat`, `.cmd`) by combining:

1. **Non-executing Static Analysis Engine** (syntax, command categories, PowerShell invocation, file/registry/network/process inspection, obfuscation, persistence, line-level evidence).
2. **Versioned Feature Extraction & Machine Learning Engine** (`TF-IDF + SVM`, `Random Forest`, `LightGBM`) trained in an isolated VMware environment.
3. **LangGraph ReAct AI Agent** (provider-agnostic Tool Calling, `Reason -> Act -> Observe -> Final Answer`, verifiable evidence synthesis without exposing internal LLM Chain-of-Thought).

---

## Dual-Environment Deployment Model

| Environment | Root Path | Responsibilities |
| :--- | :--- | :--- |
| **Windows Host** (Official Source) | `E:\BATCHGUARD_AI` | Development, FastAPI Backend, React Dashboard, Static Analysis, Feature Extraction, AI Agent, Unit/Integration Tests, Inference using synced models |
| **VMware Windows Guest** (ML Lab) | `C:\BATCHGUARD_AI` | Isolated Python venv (`.venv_ml`), Windows Batch Dataset storage, Preprocessing, Training, Cross-Validation, Evaluation, Exporting verified models back to Host |

### Non-Negotiable Isolation & Security Rules
- Uploaded `.bat` / `.cmd` scripts are **never executed**.
- No large datasets or training runs are stored inside the Host source directory.
- Host and VMware Guest use strictly separate Python 3.11 virtual environments.
- Never train directly from a VMware Shared Folder; sync source into `C:\BATCHGUARD_AI\project` on VM local disk first.
- API keys are loaded strictly from environment variables (`.env`), never committed to source code.

---

## Project Structure (Host: `E:\BATCHGUARD_AI`)

```text
E:\BATCHGUARD_AI\
├── backend/
│   ├── app/
│   │   ├── api/              # FastAPI routers & Pydantic schemas
│   │   ├── core/             # Config, logging, exceptions, security validators
│   │   ├── static_analysis/  # Phase 2: Batch parser, obfuscation, rule engine
│   │   ├── features/         # Phase 4: Versioned feature extractor
│   │   ├── ml/               # Phase 4: Training, evaluation, model loader
│   │   ├── agent/            # Phase 5: LangGraph ReAct state & graph
│   │   ├── tools/            # Phase 5: Structured analysis tools for Agent
│   │   └── database/         # SQLAlchemy engine & ORM models (SQLite)
│   ├── requirements.txt
│   ├── requirements-ml.txt
│   ├── requirements-agent.txt
│   └── main.py
├── frontend/                 # React + TypeScript + Vite + Tailwind CSS + Recharts
├── configs/                  # app_config.yaml and .env.example
├── models/                   # Synced trained models + registry.json
├── scripts/                  # PowerShell scripts for Host & VMware Guest
├── tests/                    # Unit and integration tests (pytest)
├── docs/                     # Architecture and Host/VM setup documentation
└── README.md
```

---

## Quick Start on Windows Host (PowerShell)

### 1. Setup Host Environment
```powershell
Set-Location E:\BATCHGUARD_AI
.\scripts\setup_host.ps1
```

### 2. Run Backend & Frontend
```powershell
# Terminal 1: FastAPI Backend
Set-Location E:\BATCHGUARD_AI\backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# Terminal 2: React Frontend
Set-Location E:\BATCHGUARD_AI\frontend
npm run dev
```

Or launch both automatically:
```powershell
Set-Location E:\BATCHGUARD_AI
.\scripts\setup_host.ps1 -StartServices
```

### 3. Run Verification Tests
```powershell
Set-Location E:\BATCHGUARD_AI
.\backend\.venv\Scripts\python.exe -m pytest -v
```



---

## Development Roadmap

- [x] **Phase 1**: Host environment check, project structure, Backend/Frontend skeletons, centralized configs, Host/VMware PowerShell scripts, Phase 1 tests.
- [x] **Phase 2**: Static Analysis Engine (parser, command/string/obfuscation/behavior analyzers, Contextual Rule Engine, unit tests).
- [x] **Phase 3**: VMware Guest workspace (`C:\BATCHGUARD_AI`), isolated `.venv_ml` (Python 3.11.9), clean source sync verification.
- [x] **Phase 4**: Windows Batch Dataset curation (real local + curated synthetic with origin transparency, SHA-256 deduplication, 70/15/15 splits), versioned 46-dim Feature Extraction, ML training (`TF-IDF + SVM`, `Random Forest`, `LightGBM`), held-out Test evaluation, Confusion Matrices & verified model sync to Host.
- [x] **Phase 5**: LangGraph ReAct AI Agent (`Reason -> Act -> Observe -> Final Answer`) & 8 structured analysis tools with anti-prompt-injection guardrails.
- [x] **Phase 6**: Full 10-page Cybersecurity SaaS Frontend connected to live Backend APIs.
- [x] **Phase 7**: End-to-end integration, security verification, automated unit/integration test suite, and documentation.

---

## VMware Experimental Benchmark (Real GitHub BAT/CMD Corpus — 491 Samples)

Trained strictly inside VMware Guest (`C:\BATCHGUARD_AI`, seed `42`, **491 unique real `.bat`/`.cmd` samples** downloaded directly from GitHub into VMware — `fkie-cad/windowsScripts`, `npocmaka/batch.scripts`, `tyler-macinnis/windows-batch-toolkit`, `SoulSploit/Malware`, and audited public Batch malware repositories; `343 train / 74 validation / 74 test` with zero SHA-256 and zero semantic-fingerprint leakage):

| Model | CV F1 (5-fold) | Accuracy | Precision | Recall | F1-Score | ROC-AUC | FPR | Train Time | Inference (ms/sample) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **TF-IDF + Calibrated Linear SVM** (`svm_v1.0.0`, Active on VM) | 0.9751 | **94.59%** | **96.43%** | **90.00%** | **93.10%** | **0.9871** | **2.27%** | 40.5338s | 0.8969 ms |
| **Random Forest Classifier** (`random_forest_v1.0.0`) | 0.9091 | **90.54%** | **87.10%** | **90.00%** | **88.52%** | **0.9473** | **9.09%** | 14.7205s | 0.0370 ms |
| **LightGBM Classifier** (`lightgbm_v1.0.0`) | 0.9394 | **86.49%** | **81.25%** | **86.67%** | **83.87%** | **0.9136** | **13.64%** | 2.9286s | 0.0153 ms |

---

## Documentation
- Architecture Overview: [docs/architecture.md](docs/architecture.md)
- Host & VMware Setup Guide: [docs/setup_host_and_vm.md](docs/setup_host_and_vm.md)
- Experimental Report (Vietnamese Thesis Ready): [docs/experimental_report.md](docs/experimental_report.md)
- Security & Anti-Prompt-Injection Design: [docs/security_design.md](docs/security_design.md)
