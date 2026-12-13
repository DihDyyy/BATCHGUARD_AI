"""Structured, non-executing analysis tools callable by the BatchGuard ReAct AI Agent.

Implements all 8 required tools:
  1. batch_parser_tool
  2. command_analyzer_tool
  3. string_analyzer_tool
  4. obfuscation_detector_tool
  5. behavior_analyzer_tool
  6. ml_classifier_tool
  7. evidence_collector_tool
  8. risk_assessment_tool

Security invariant: Tools operate solely on immutable script text in memory.
The LLM cannot alter tool outputs or fabricate evidence.
"""

from typing import Any

from app.core.exceptions import ModelNotReadyError
from app.ml.inference import ml_inference_service
from app.static_analysis.analyzer import run_static_analysis
from app.static_analysis.command_analyzer import analyze_commands_and_behaviors
from app.static_analysis.obfuscation_detector import detect_obfuscation
from app.static_analysis.parser import parse_batch_script
from app.static_analysis.string_analyzer import analyze_strings


def batch_parser_tool(script_text: str) -> dict[str, Any]:
    """Parse Windows Batch syntax, structure, labels, and environment variables."""
    parsed = parse_batch_script(script_text)
    return {
        "tool": "batch_parser_tool",
        "total_lines": parsed.total_lines,
        "non_empty_lines": parsed.non_empty_lines,
        "comment_lines": parsed.comment_lines,
        "label_count": parsed.label_count,
        "labels": parsed.labels[:20],
        "env_vars_defined_count": len(parsed.env_vars_defined),
        "env_vars_defined_keys": list(parsed.env_vars_defined.keys())[:25],
        "env_vars_referenced_count": len(parsed.env_vars_referenced),
        "uses_delayed_expansion": parsed.uses_delayed_expansion,
        "uses_echo_off": parsed.uses_echo_off,
        "max_line_length": parsed.max_line_length,
        "avg_line_length": parsed.avg_line_length,
    }


def command_analyzer_tool(script_text: str) -> dict[str, Any]:
    """Analyze CMD/PowerShell/system command frequencies and line-level command matches."""
    parsed = parse_batch_script(script_text)
    cmd_counts, findings = analyze_commands_and_behaviors(parsed)
    return {
        "tool": "command_analyzer_tool",
        "command_counts": cmd_counts,
        "unique_commands": len(cmd_counts),
        "total_command_invocations": sum(cmd_counts.values()),
        "suspicious_command_findings_count": len(findings),
        "top_findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "category": f.category,
                "severity": f.severity,
                "line_number": f.line_number,
                "matched_text": f.matched_text,
            }
            for f in findings[:15]
        ],
    }


def string_analyzer_tool(script_text: str) -> dict[str, Any]:
    """Extract URLs, IPs, domains, file paths, registry keys, Base64 payloads, and entropy."""
    parsed = parse_batch_script(script_text)
    s = analyze_strings(parsed, script_text)
    return {
        "tool": "string_analyzer_tool",
        "urls": s.urls,
        "ips": s.ips,
        "domains": s.domains,
        "file_paths": s.file_paths[:20],
        "registry_keys": s.registry_keys[:20],
        "base64_candidates_count": len(s.base64_candidates),
        "decoded_base64_previews": s.decoded_base64_previews,
        "suspicious_keywords": s.suspicious_keywords,
        "shannon_entropy": s.shannon_entropy,
    }


def obfuscation_detector_tool(script_text: str) -> dict[str, Any]:
    """Detect Batch obfuscation and DOSfuscation techniques with line-level evidence."""
    parsed = parse_batch_script(script_text)
    summary, findings = detect_obfuscation(parsed, script_text)
    return {
        "tool": "obfuscation_detector_tool",
        "detected": summary.detected,
        "obfuscation_score": summary.obfuscation_score,
        "techniques": summary.techniques,
        "caret_escape_count": summary.caret_escape_count,
        "var_slicing_count": summary.var_slicing_count,
        "var_substitution_count": summary.var_substitution_count,
        "quote_splitting_count": summary.quote_splitting_count,
        "long_line_count": summary.long_line_count,
        "symbol_ratio": summary.symbol_ratio,
        "findings": [f.model_dump() for f in findings[:15]],
    }


def behavior_analyzer_tool(script_text: str) -> dict[str, Any]:
    """Evaluate contextual multi-command behaviors, attack chains, and risk score."""
    report = run_static_analysis(script_text)
    return {
        "tool": "behavior_analyzer_tool",
        "static_classification": report.classification,
        "static_risk_score": report.risk_score,
        "behavior_categories": report.behavior_categories,
        "correlations": [c.model_dump() for c in report.correlations],
        "finding_count": len(report.findings),
        "summary": report.summary,
    }


def ml_classifier_tool(script_text: str) -> dict[str, Any]:
    """Invoke the verified synced ML model from models/registry.json."""
    try:
        pred = ml_inference_service.predict(script_text)
        return {"tool": "ml_classifier_tool", **pred}
    except ModelNotReadyError as exc:
        return {
            "tool": "ml_classifier_tool",
            "available": False,
            "predicted_label": "Unknown",
            "malicious_probability": None,
            "detail": exc.message,
        }


def evidence_collector_tool(
    script_text: str,
    collected_outputs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Aggregate verifiable line-level evidence from Static Analysis and ML observations."""
    report = run_static_analysis(script_text)
    ml_out = (collected_outputs or {}).get("ml_classifier_tool")

    evidence_items = [
        {
            "source": "static_analysis",
            "rule_id": f.rule_id,
            "category": f.category,
            "severity": f.severity,
            "line_number": f.line_number,
            "line_content": f.line_content,
            "matched_text": f.matched_text,
            "explanation": f.explanation,
        }
        for f in report.findings
    ]

    for corr in report.correlations:
        evidence_items.append(
            {
                "source": "contextual_correlation",
                "rule_id": corr.correlation_id,
                "category": ",".join(corr.categories),
                "severity": "high" if corr.score_delta >= 18 else "medium",
                "line_number": corr.line_numbers[0] if corr.line_numbers else 1,
                "line_content": f"Correlated lines: {corr.line_numbers}",
                "matched_text": corr.title,
                "explanation": corr.explanation,
            }
        )

    if isinstance(ml_out, dict) and ml_out.get("available"):
        evidence_items.append(
            {
                "source": "ml_classifier",
                "rule_id": f"ML-{ml_out.get('model_type', 'model').upper()}",
                "category": "ml_prediction",
                "severity": "high" if (ml_out.get("malicious_probability") or 0) >= 0.7 else "info",
                "line_number": 0,
                "line_content": f"Model {ml_out.get('model_id')} (schema {ml_out.get('feature_schema_version')})",
                "matched_text": f"p_malicious={ml_out.get('malicious_probability')}",
                "explanation": (
                    f"ML model '{ml_out.get('model_name')}' predicted {ml_out.get('predicted_label')} "
                    f"with malicious probability {ml_out.get('malicious_probability')}."
                ),
            }
        )

    return {
        "tool": "evidence_collector_tool",
        "evidence_count": len(evidence_items),
        "evidence": evidence_items,
        "ioc_summary": {
            "urls": report.strings.urls,
            "ips": report.strings.ips,
            "registry_keys": report.strings.registry_keys,
        },
    }


def risk_assessment_tool(
    script_text: str,
    collected_outputs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Reconcile Static Analysis Rule Engine and ML Classifier into a final risk verdict.

    Never fabricates evidence; explicitly notes agreement or divergence between Static & ML.
    """
    report = run_static_analysis(script_text)
    ml_out = (collected_outputs or {}).get("ml_classifier_tool")

    static_score = float(report.risk_score)
    ml_available = isinstance(ml_out, dict) and bool(ml_out.get("available"))
    ml_prob = float(ml_out["malicious_probability"]) if ml_available else None

    label_vi = {
        "Benign": "An toàn",
        "Suspicious": "Đáng ngờ",
        "Malicious": "Độc hại",
        "Unknown": "Chưa xác định",
    }

    if ml_available and ml_prob is not None:
        ml_score = ml_prob * 100.0
        # Weighted fusion: 55% contextual static engine + 45% verified ML model
        combined_score = round(0.55 * static_score + 0.45 * ml_score, 2)
        agreement = report.classification == ml_out.get("predicted_label")
        # Guardrail: Critical multi-indicator static findings keep high priority
        if static_score >= 75.0 and combined_score < 65.0:
            combined_score = round(max(combined_score, 68.0), 2)
        static_vi = label_vi.get(report.classification, report.classification)
        ml_vi = label_vi.get(str(ml_out.get("predicted_label")), str(ml_out.get("predicted_label")))
        reconciliation_note = (
            f"Phân tích tĩnh ({static_vi}, {static_score}/100) và "
            f"Mô hình ML ({ml_vi}, xác suất độc hại={ml_prob * 100:.1f}%) "
            + ("đồng thuận." if agreement else "có chênh lệch; đã áp dụng tổng hợp có trọng số (55% Tĩnh + 45% ML).")
        )
    else:
        combined_score = round(static_score, 2)
        agreement = None
        static_vi = label_vi.get(report.classification, report.classification)
        reconciliation_note = (
            f"Kết luận dựa trên Phân tích tĩnh ngữ cảnh ({static_vi}, {static_score}/100); "
            "chưa có mô hình ML đang hoạt động."
        )

    if combined_score >= 65.0:
        final_label = "Malicious"
    elif combined_score >= 25.0:
        final_label = "Suspicious"
    else:
        final_label = "Benign"

    return {
        "tool": "risk_assessment_tool",
        "final_classification": final_label,
        "final_risk_score": combined_score,
        "static_risk_score": static_score,
        "static_classification": report.classification,
        "ml_available": ml_available,
        "ml_probability": ml_prob,
        "static_ml_agreement": agreement,
        "reconciliation_note": reconciliation_note,
    }


TOOL_REGISTRY: dict[str, dict[str, Any]] = {
    "batch_parser_tool": {
        "fn": batch_parser_tool,
        "description": "Parse Windows Batch syntax, structure, labels, and environment variables.",
    },
    "command_analyzer_tool": {
        "fn": command_analyzer_tool,
        "description": "Analyze command frequencies and line-level suspicious command invocations.",
    },
    "string_analyzer_tool": {
        "fn": string_analyzer_tool,
        "description": "Extract URLs, IPs, domains, paths, registry keys, Base64 payloads, and entropy.",
    },
    "obfuscation_detector_tool": {
        "fn": obfuscation_detector_tool,
        "description": "Detect caret escapes, variable slicing, quote splitting, and DOSfuscation.",
    },
    "behavior_analyzer_tool": {
        "fn": behavior_analyzer_tool,
        "description": "Evaluate contextual multi-command attack chains and static risk.",
    },
    "ml_classifier_tool": {
        "fn": ml_classifier_tool,
        "description": "Run the verified ML classifier synced from VMware.",
    },
    "evidence_collector_tool": {
        "fn": evidence_collector_tool,
        "description": "Aggregate verifiable evidence across Static Analysis and ML outputs.",
    },
    "risk_assessment_tool": {
        "fn": risk_assessment_tool,
        "description": "Reconcile Static Analysis and ML results into the final classification and risk score.",
    },
}
