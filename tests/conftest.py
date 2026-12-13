"""Pytest configuration for BatchGuard AI Phase 1 tests."""

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Use an isolated temporary SQLite database during test runs
TEST_DB_PATH = PROJECT_ROOT / "tests" / ".test_batchguard.db"
os.environ["BATCHGUARD_DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["BATCHGUARD_ENV"] = "testing"
