"""Pydantic schemas for the non-executing Static Analysis Engine."""

from typing import Literal

from pydantic import BaseModel, Field

SeverityLevel = Literal["info", "low", "medium", "high", "critical"]
BehaviorCategory = Literal[
    "powershell",
    "obfuscation",
    "network",
    "persistence",
    "defense_evasion",
    "registry",
    "file_ops",
    "process_execution",
    "reconnaissance",
    "credential_access",
    "script_structure",
]
ClassificationLabel = Literal["Benign", "Suspicious", "Malicious", "Unknown"]


class ParsedLine(BaseModel):
    """Represents a logical line from a Windows Batch script."""

    line_number: int
    raw: str
    normalized: str
    deobfuscated: str
    is_comment: bool = False
    is_label: bool = False
    is_blank: bool = False
    commands: list[str] = Field(default_factory=list)


class ParsedBatchScript(BaseModel):
    """Structured parse output of a Batch script."""

    total_lines: int
    non_empty_lines: int
    comment_lines: int
    label_count: int
    labels: list[str] = Field(default_factory=list)
    env_vars_defined: dict[str, str] = Field(default_factory=dict)
    env_vars_referenced: list[str] = Field(default_factory=list)
    uses_delayed_expansion: bool = False
    uses_echo_off: bool = False
    max_line_length: int = 0
    avg_line_length: float = 0.0
    lines: list[ParsedLine] = Field(default_factory=list)


class StaticFinding(BaseModel):
    """A single verifiable line-referenced finding from static analysis."""

    rule_id: str
    title: str
    category: BehaviorCategory
    severity: SeverityLevel
    line_number: int
    line_content: str
    matched_text: str
    explanation: str
    weight: float = Field(ge=0.0, le=100.0)


class ContextualCorrelation(BaseModel):
    """Represents a multi-indicator attack chain or benign-context adjustment."""

    correlation_id: str
    title: str
    categories: list[str]
    line_numbers: list[int]
    score_delta: float
    explanation: str


class ExtractedStringsSummary(BaseModel):
    """IOCs and string artifacts extracted statically from the script."""

    urls: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    file_paths: list[str] = Field(default_factory=list)
    registry_keys: list[str] = Field(default_factory=list)
    base64_candidates: list[str] = Field(default_factory=list)
    decoded_base64_previews: list[str] = Field(default_factory=list)
    suspicious_keywords: list[str] = Field(default_factory=list)
    shannon_entropy: float = 0.0


class ObfuscationSummary(BaseModel):
    """Summary of detected obfuscation techniques."""

    detected: bool = False
    obfuscation_score: float = Field(default=0.0, ge=0.0, le=100.0)
    techniques: list[str] = Field(default_factory=list)
    caret_escape_count: int = 0
    var_slicing_count: int = 0
    var_substitution_count: int = 0
    quote_splitting_count: int = 0
    long_line_count: int = 0
    symbol_ratio: float = 0.0


class StaticAnalysisReport(BaseModel):
    """Complete verifiable report produced by the Static Analysis Engine."""

    engine_version: str = "1.0.0"
    classification: ClassificationLabel
    risk_score: float = Field(ge=0.0, le=100.0)
    command_counts: dict[str, int] = Field(default_factory=dict)
    behavior_categories: dict[str, int] = Field(default_factory=dict)
    findings: list[StaticFinding] = Field(default_factory=list)
    correlations: list[ContextualCorrelation] = Field(default_factory=list)
    strings: ExtractedStringsSummary
    obfuscation: ObfuscationSummary
    structure: dict[str, int | float | bool] = Field(default_factory=dict)
    summary: str
