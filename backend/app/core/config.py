"""Centralized configuration loader for BatchGuard AI.

Loads non-secret defaults from `configs/app_config.yaml` and overrides them with
environment variables (e.g. `BATCHGUARD_*`). Secrets such as LLM API keys are
strictly loaded from environment variables and never stored in source files.
"""

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "configs" / "app_config.yaml"
DEFAULT_ENV_PATH = PROJECT_ROOT / ".env"


def _load_yaml_config(config_path: Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """Load non-secret YAML configuration safely."""
    if not config_path.exists():
        return {}
    with config_path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data if isinstance(data, dict) else {}


class Settings(BaseSettings):
    """Application settings resolved from environment variables and YAML config."""

    model_config = SettingsConfigDict(
        env_prefix="BATCHGUARD_",
        env_file=str(DEFAULT_ENV_PATH),
        env_file_encoding="utf-8",
        extra="ignore",
        protected_namespaces=("settings_",),
    )

    app_name: str = "BatchGuard AI"
    app_version: str = "0.1.0"
    env: str = "development"
    api_prefix: str = "/api/v1"

    host: str = "127.0.0.1"
    port: int = 8000
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ]
    )

    # Security limits
    allowed_extensions: list[str] = Field(default_factory=lambda: [".bat", ".cmd"])
    max_upload_size_bytes: int = 2 * 1024 * 1024  # 2 MB
    analysis_timeout_seconds: int = 30
    allowed_encodings: list[str] = Field(
        default_factory=lambda: ["utf-8", "utf-8-sig", "cp1252", "latin-1"]
    )

    # Database
    database_url: str = Field(
        default_factory=lambda: f"sqlite:///{(PROJECT_ROOT / 'backend' / 'batchguard.db').as_posix()}"
    )

    # Models
    models_dir: Path = Field(default_factory=lambda: PROJECT_ROOT / "models")
    model_registry_path: Path = Field(
        default_factory=lambda: PROJECT_ROOT / "models" / "registry.json"
    )
    feature_schema_version: str = "1.0.0"

    # LLM Provider (provider-agnostic; API key from env only)
    llm_provider: str = "unconfigured"
    llm_model: str = ""
    llm_api_key: str = Field(default="", repr=False)
    llm_base_url: str = ""
    agent_max_iterations: int = 8
    agent_timeout_seconds: int = 60

    # Logging
    log_level: str = "INFO"
    log_file: Path = Field(
        default_factory=lambda: PROJECT_ROOT / "backend" / "logs" / "batchguard_backend.log"
    )

    @property
    def is_llm_configured(self) -> bool:
        """Return True if an LLM provider and model have been configured."""
        if not self.llm_provider or self.llm_provider.lower() == "unconfigured":
            return False
        if not self.llm_model:
            return False
        if self.llm_provider.lower() == "ollama":
            return True
        return bool(self.llm_api_key)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance merged with YAML defaults."""
    yaml_cfg = _load_yaml_config()
    overrides: dict[str, Any] = {}

    app_cfg = yaml_cfg.get("app", {})
    if "name" in app_cfg:
        overrides["app_name"] = app_cfg["name"]
    if "version" in app_cfg:
        overrides["app_version"] = app_cfg["version"]
    if "api_prefix" in app_cfg:
        overrides["api_prefix"] = app_cfg["api_prefix"]

    server_cfg = yaml_cfg.get("server", {})
    if "cors_origins" in server_cfg:
        overrides["cors_origins"] = server_cfg["cors_origins"]

    sec_cfg = yaml_cfg.get("security", {})
    if "allowed_extensions" in sec_cfg:
        overrides["allowed_extensions"] = sec_cfg["allowed_extensions"]
    if "max_upload_size_bytes" in sec_cfg:
        overrides["max_upload_size_bytes"] = sec_cfg["max_upload_size_bytes"]
    if "analysis_timeout_seconds" in sec_cfg:
        overrides["analysis_timeout_seconds"] = sec_cfg["analysis_timeout_seconds"]
    if "allowed_encodings" in sec_cfg:
        overrides["allowed_encodings"] = sec_cfg["allowed_encodings"]

    models_cfg = yaml_cfg.get("models", {})
    if "feature_schema_version" in models_cfg:
        overrides["feature_schema_version"] = models_cfg["feature_schema_version"]

    agent_cfg = yaml_cfg.get("agent", {})
    if "max_iterations" in agent_cfg:
        overrides["agent_max_iterations"] = agent_cfg["max_iterations"]
    if "timeout_seconds" in agent_cfg:
        overrides["agent_timeout_seconds"] = agent_cfg["timeout_seconds"]

    return Settings(**overrides)
