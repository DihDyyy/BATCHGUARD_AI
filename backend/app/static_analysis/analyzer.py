"""Unified Static Analysis Engine entry point for Windows Batch scripts."""

from collections import Counter

from app.static_analysis.command_analyzer import analyze_commands_and_behaviors
from app.static_analysis.obfuscation_detector import detect_obfuscation
from app.static_analysis.parser import parse_batch_script
from app.static_analysis.rule_engine import evaluate_contextual_risk
from app.static_analysis.schemas import StaticAnalysisReport
from app.static_analysis.string_analyzer import analyze_strings


def run_static_analysis(script_text: str) -> StaticAnalysisReport:
    """Execute the full non-executing static analysis pipeline on a Batch script.

    Pipeline stages:
      1. Lexical parsing, caret-continuation joining, and safe static variable resolution.
      2. String, IOC (URL/IP/domain/path/registry), entropy, and Base64 extraction.
      3. Obfuscation / DOSfuscation detection.
      4. Command frequency & multi-category behavior detection.
      5. Contextual Rule Engine correlation & risk classification.
    """
    parsed = parse_batch_script(script_text)
    strings = analyze_strings(parsed, script_text)
    obfuscation, obf_findings = detect_obfuscation(parsed, script_text)
    command_counts, behavior_findings = analyze_commands_and_behaviors(parsed)

    all_findings = sorted(
        obf_findings + behavior_findings,
        key=lambda f: (f.line_number, -f.weight, f.rule_id),
    )

    risk_score, classification, correlations, summary = evaluate_contextual_risk(
        findings=all_findings,
        strings=strings,
        obfuscation=obfuscation,
    )

    category_counts = dict(Counter(f.category for f in all_findings))
    structure = {
        "total_lines": parsed.total_lines,
        "non_empty_lines": parsed.non_empty_lines,
        "comment_lines": parsed.comment_lines,
        "label_count": parsed.label_count,
        "env_vars_defined_count": len(parsed.env_vars_defined),
        "env_vars_referenced_count": len(parsed.env_vars_referenced),
        "uses_delayed_expansion": parsed.uses_delayed_expansion,
        "uses_echo_off": parsed.uses_echo_off,
        "max_line_length": parsed.max_line_length,
        "avg_line_length": parsed.avg_line_length,
    }

    return StaticAnalysisReport(
        classification=classification,
        risk_score=risk_score,
        command_counts=command_counts,
        behavior_categories=category_counts,
        findings=all_findings,
        correlations=correlations,
        strings=strings,
        obfuscation=obfuscation,
        structure=structure,
        summary=summary,
    )
