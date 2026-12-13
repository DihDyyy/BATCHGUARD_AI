"""Static Analysis Engine for non-executing Windows Batch (.bat/.cmd) inspection."""

from app.static_analysis.analyzer import run_static_analysis
from app.static_analysis.parser import parse_batch_script
from app.static_analysis.schemas import (
    ContextualCorrelation,
    ExtractedStringsSummary,
    ObfuscationSummary,
    ParsedBatchScript,
    StaticAnalysisReport,
    StaticFinding,
)

__all__ = [
    "ContextualCorrelation",
    "ExtractedStringsSummary",
    "ObfuscationSummary",
    "ParsedBatchScript",
    "StaticAnalysisReport",
    "StaticFinding",
    "parse_batch_script",
    "run_static_analysis",
]
