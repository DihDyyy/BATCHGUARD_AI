"""Contextual Rule Engine for BatchGuard AI.

Evaluates relationships across findings instead of labeling a script malicious
based on any single isolated command.
"""

from collections import defaultdict

from app.static_analysis.schemas import (
    ClassificationLabel,
    ContextualCorrelation,
    ExtractedStringsSummary,
    ObfuscationSummary,
    StaticFinding,
)


def evaluate_contextual_risk(
    findings: list[StaticFinding],
    strings: ExtractedStringsSummary,
    obfuscation: ObfuscationSummary,
) -> tuple[float, ClassificationLabel, list[ContextualCorrelation], str]:
    """Compute contextual risk score (0-100), classification, correlations, and summary."""
    by_category: dict[str, list[StaticFinding]] = defaultdict(list)
    by_rule: dict[str, list[StaticFinding]] = defaultdict(list)
    for f in findings:
        by_category[f.category].append(f)
        by_rule[f.rule_id].append(f)

    # Diminishing returns per repeated rule_id so 20 identical benign lines don't explode score
    base_score = 0.0
    for rule_id, rule_findings in by_rule.items():
        # Full weight for first occurrence, 30% for second, 10% for third (cap at 3)
        weights = [f.weight for f in rule_findings[:3]]
        multipliers = [1.0, 0.3, 0.1]
        for w, mult in zip(weights, multipliers):
            base_score += w * mult

    correlations: list[ContextualCorrelation] = []
    bonus_score = 0.0

    # --- Contextual Attack-Chain Correlations ---

    # 1. Download + Execution Chain
    has_download = bool(by_category["network"]) or bool(strings.urls)
    has_exec = bool(
        by_category["powershell"]
        or by_category["process_execution"]
        or by_rule.get("FIL-001")
    )
    if has_download and has_exec:
        lines = sorted(
            {f.line_number for f in (by_category["network"] + by_category["powershell"] + by_category["process_execution"])}
        )[:10]
        delta = 22.0
        bonus_score += delta
        correlations.append(
            ContextualCorrelation(
                correlation_id="CTX-CHAIN-001",
                title="Download-and-Execute Chain",
                categories=["network", "execution"],
                line_numbers=lines,
                score_delta=delta,
                explanation=(
                    "Combines remote network retrieval or URL indicators with script/binary execution, "
                    "consistent with staged malware dropper behavior."
                ),
            )
        )

    # 2. Obfuscation + Suspicious Execution / Network / Persistence
    has_active_behavior = bool(
        by_category["powershell"]
        or by_category["network"]
        or by_category["persistence"]
        or by_category["defense_evasion"]
        or by_category["process_execution"]
    )
    if obfuscation.detected and has_active_behavior:
        lines = sorted(
            {f.line_number for f in by_category["obfuscation"]}
        )[:10]
        delta = 20.0
        bonus_score += delta
        correlations.append(
            ContextualCorrelation(
                correlation_id="CTX-CHAIN-002",
                title="Obfuscated Payload Execution",
                categories=["obfuscation", "execution"],
                line_numbers=lines,
                score_delta=delta,
                explanation=(
                    "Obfuscation techniques are paired with active execution, network, persistence, "
                    "or evasion commands, strongly indicating intentional evasion."
                ),
            )
        )

    # 3. Defense Evasion + Persistence / Credential Access
    if by_category["defense_evasion"] and (
        by_category["persistence"] or by_category["credential_access"] or by_category["network"]
    ):
        lines = sorted(
            {
                f.line_number
                for f in (
                    by_category["defense_evasion"]
                    + by_category["persistence"]
                    + by_category["credential_access"]
                )
            }
        )[:10]
        delta = 24.0
        bonus_score += delta
        correlations.append(
            ContextualCorrelation(
                correlation_id="CTX-CHAIN-003",
                title="Defense Evasion Combined with Persistence or Exfiltration",
                categories=["defense_evasion", "persistence"],
                line_numbers=lines,
                score_delta=delta,
                explanation=(
                    "Disabling security controls or deleting recovery data alongside persistence "
                    "or credential harvesting represents a high-confidence malicious workflow."
                ),
            )
        )

    # 4. Encoded Base64 Decoded to Suspicious Indicators
    if strings.decoded_base64_previews and any(
        kw in " ".join(strings.decoded_base64_previews).lower()
        for kw in ("http://", "https://", "iex", "invoke-", "downloadstring", "bypass", "cmd")
    ):
        delta = 18.0
        bonus_score += delta
        correlations.append(
            ContextualCorrelation(
                correlation_id="CTX-CHAIN-004",
                title="Hidden Base64 Payload Contains Executable/Network Logic",
                categories=["obfuscation", "powershell"],
                line_numbers=[f.line_number for f in by_rule.get("PS-001", [])][:5],
                score_delta=delta,
                explanation=(
                    "Static Base64 decoding revealed embedded URLs or PowerShell execution primitives."
                ),
            )
        )

    # 5. Self-Deletion Combined with Active Behavior
    if by_rule.get("FIL-002") and (
        by_category["persistence"] or by_category["network"] or by_category["defense_evasion"]
    ):
        delta = 12.0
        bonus_score += delta
        correlations.append(
            ContextualCorrelation(
                correlation_id="CTX-CHAIN-005",
                title="Anti-Forensic Self-Deletion After Malicious Action",
                categories=["file_ops", "defense_evasion"],
                line_numbers=[f.line_number for f in by_rule["FIL-002"]][:5],
                score_delta=delta,
                explanation="Script removes itself after staging persistence, network, or evasion activity.",
            )
        )

    raw_total = base_score + bonus_score

    # --- Contextual Guardrail: Do NOT declare Malicious on a single isolated non-critical command ---
    distinct_categories = {f.category for f in findings if f.severity != "info"}
    has_critical_rule = any(f.severity == "critical" for f in findings)
    if len(findings) <= 1 and not has_critical_rule and not correlations:
        if raw_total >= 65.0:
            raw_total = 55.0
        elif len(distinct_categories) <= 1 and raw_total > 35.0:
            raw_total = 35.0
            correlations.append(
                ContextualCorrelation(
                    correlation_id="CTX-GUARD-001",
                    title="Single-Indicator Dampening Applied",
                    categories=sorted(distinct_categories),
                    line_numbers=[f.line_number for f in findings],
                    score_delta=0.0,
                    explanation=(
                        "Only a single isolated non-critical indicator was observed without "
                        "corroborating obfuscation, evasion, or multi-stage context."
                    ),
                )
            )

    risk_score = round(min(100.0, max(0.0, raw_total)), 2)

    if risk_score >= 65.0:
        classification: ClassificationLabel = "Malicious"
    elif risk_score >= 25.0:
        classification = "Suspicious"
    else:
        classification = "Benign"

    # Build verifiable human-readable summary
    if not findings:
        summary = (
            "Static analysis detected no suspicious commands, obfuscation, or persistence "
            "indicators. Script exhibits benign administrative/utility structure."
        )
    else:
        top_cats = ", ".join(sorted(by_category.keys()))
        corr_note = (
            f" Correlated attack chains: {', '.join(c.title for c in correlations)}."
            if correlations
            else ""
        )
        summary = (
            f"Static analysis classified script as {classification} (risk score {risk_score}/100) "
            f"based on {len(findings)} line-referenced finding(s) across categories: {top_cats}.{corr_note}"
        )

    return risk_score, classification, correlations, summary
