"""Obfuscation and DOSfuscation detector for Windows Batch scripts."""

import re

from app.static_analysis.schemas import (
    ObfuscationSummary,
    ParsedBatchScript,
    StaticFinding,
)
from app.static_analysis.string_analyzer import compute_shannon_entropy

_CARET_INLINE_RE = re.compile(r"[A-Za-z]\^[A-Za-z]")
_VAR_SLICE_RE = re.compile(r"[%!][A-Za-z0-9_.\-]+:~-?\d+(?:,-?\d+)?[%!]")
_VAR_SUBST_RE = re.compile(r"[%!][A-Za-z0-9_.\-]+:[^~=%!]+=[^%!]*[%!]")
_QUOTE_SPLIT_RE = re.compile(r'[A-Za-z]""[A-Za-z]')
_SINGLE_CHAR_SET_RE = re.compile(r"^\s*@?set\s+[A-Za-z0-9_]{1,8}=.{1,3}\s*$", re.IGNORECASE)
_CERTUTIL_DECODE_RE = re.compile(r"\bcertutil\b.*-decode", re.IGNORECASE)


def detect_obfuscation(
    parsed: ParsedBatchScript, raw_script: str
) -> tuple[ObfuscationSummary, list[StaticFinding]]:
    """Detect common Batch obfuscation / DOSfuscation techniques with line-level evidence."""
    findings: list[StaticFinding] = []
    techniques: set[str] = set()

    caret_count = 0
    slice_count = 0
    subst_count = 0
    quote_split_count = 0
    long_line_count = 0
    single_char_set_lines: list[tuple[int, str]] = []

    for line in parsed.lines:
        if line.is_blank or line.is_comment:
            continue

        raw = line.raw
        # 1. Caret insertion obfuscation (e.g. p^o^w^e^r^s^h^e^l^l)
        c_matches = _CARET_INLINE_RE.findall(raw)
        if len(c_matches) >= 2:
            caret_count += len(c_matches)
            techniques.add("caret_escape_obfuscation")
            findings.append(
                StaticFinding(
                    rule_id="OBF-001",
                    title="Caret Character Insertion Obfuscation",
                    category="obfuscation",
                    severity="high" if len(c_matches) >= 4 else "medium",
                    line_number=line.line_number,
                    line_content=raw[:260],
                    matched_text=", ".join(c_matches[:6]),
                    explanation=(
                        f"Line uses {len(c_matches)} inline caret (^) escapes inside tokens, "
                        "commonly used to evade signature-based Batch inspection."
                    ),
                    weight=20.0 if len(c_matches) >= 4 else 12.0,
                )
            )

        # 2. Environment variable substring slicing (DOSfuscation)
        s_matches = _VAR_SLICE_RE.findall(raw)
        if len(s_matches) >= 2:
            slice_count += len(s_matches)
            techniques.add("env_variable_substring_slicing")
            findings.append(
                StaticFinding(
                    rule_id="OBF-002",
                    title="Environment Variable Substring Slicing (DOSfuscation)",
                    category="obfuscation",
                    severity="high" if len(s_matches) >= 3 else "medium",
                    line_number=line.line_number,
                    line_content=raw[:260],
                    matched_text=", ".join(s_matches[:6]),
                    explanation=(
                        f"Detected {len(s_matches)} environment variable substring slices "
                        "used to dynamically construct commands character-by-character."
                    ),
                    weight=24.0 if len(s_matches) >= 3 else 14.0,
                )
            )
        elif len(s_matches) == 1:
            slice_count += 1

        # 3. Variable string substitution (%var:a=b%)
        sub_matches = _VAR_SUBST_RE.findall(raw)
        if len(sub_matches) >= 2:
            subst_count += len(sub_matches)
            techniques.add("variable_string_substitution")
            findings.append(
                StaticFinding(
                    rule_id="OBF-003",
                    title="Repeated Variable String Substitution",
                    category="obfuscation",
                    severity="medium",
                    line_number=line.line_number,
                    line_content=raw[:260],
                    matched_text=", ".join(sub_matches[:5]),
                    explanation="Multiple inline variable replacement patterns hide command literals.",
                    weight=14.0,
                )
            )
        elif len(sub_matches) == 1:
            subst_count += 1

        # 4. Double-quote token splitting (e.g. po""wershell)
        q_matches = _QUOTE_SPLIT_RE.findall(raw)
        if q_matches:
            quote_split_count += len(q_matches)
            techniques.add("double_quote_splitting")
            findings.append(
                StaticFinding(
                    rule_id="OBF-004",
                    title="Double-Quote Command Splitting",
                    category="obfuscation",
                    severity="medium",
                    line_number=line.line_number,
                    line_content=raw[:260],
                    matched_text=", ".join(q_matches[:5]),
                    explanation="Empty quote pairs inserted inside tokens break naive keyword matching.",
                    weight=14.0,
                )
            )

        # 5. Excessively long single lines (> 400 chars)
        if len(raw) > 400:
            long_line_count += 1
            techniques.add("excessively_long_line")
            findings.append(
                StaticFinding(
                    rule_id="OBF-005",
                    title="Excessively Long Obfuscated/Packed Line",
                    category="obfuscation",
                    severity="medium" if len(raw) < 1200 else "high",
                    line_number=line.line_number,
                    line_content=raw[:260] + "...",
                    matched_text=f"length={len(raw)}",
                    explanation=(
                        f"Line length is {len(raw)} characters, typical of encoded payloads "
                        "or flattened single-line obfuscation."
                    ),
                    weight=15.0 if len(raw) >= 1200 else 10.0,
                )
            )

        # 6. Single-char variable assembly chains
        if _SINGLE_CHAR_SET_RE.match(raw):
            single_char_set_lines.append((line.line_number, raw))

        # 7. Certutil Base64/Hex decoding
        if _CERTUTIL_DECODE_RE.search(line.deobfuscated):
            techniques.add("certutil_payload_decoding")
            findings.append(
                StaticFinding(
                    rule_id="OBF-006",
                    title="Certutil Payload Decoding",
                    category="obfuscation",
                    severity="high",
                    line_number=line.line_number,
                    line_content=raw[:260],
                    matched_text="certutil -decode",
                    explanation="Uses certutil to decode an embedded or staged payload on disk.",
                    weight=22.0,
                )
            )

    if len(single_char_set_lines) >= 6:
        techniques.add("fragmented_variable_chaining")
        first_ln, first_raw = single_char_set_lines[0]
        findings.append(
            StaticFinding(
                rule_id="OBF-007",
                title="Fragmented Variable String Assembly",
                category="obfuscation",
                severity="high",
                line_number=first_ln,
                line_content=first_raw[:260],
                matched_text=f"{len(single_char_set_lines)} fragmented set assignments",
                explanation=(
                    f"Detected {len(single_char_set_lines)} short variable assignments used to "
                    "reassemble obfuscated strings or commands at runtime."
                ),
                weight=22.0,
            )
        )

    # Calculate non-alphanumeric symbol density
    non_ws = [c for c in raw_script if not c.isspace()]
    symbols = [c for c in non_ws if not c.isalnum()]
    symbol_ratio = round(len(symbols) / len(non_ws), 4) if non_ws else 0.0
    entropy = compute_shannon_entropy(raw_script)

    if symbol_ratio > 0.42 and len(non_ws) > 80:
        techniques.add("high_symbol_density")
        findings.append(
            StaticFinding(
                rule_id="OBF-008",
                title="Abnormally High Non-Alphanumeric Symbol Density",
                category="obfuscation",
                severity="medium",
                line_number=1,
                line_content=(raw_script.splitlines()[0][:200] if raw_script.splitlines() else ""),
                matched_text=f"symbol_ratio={symbol_ratio:.2%}, entropy={entropy:.2f}",
                explanation="Elevated density of punctuation/escape symbols indicates obfuscated Batch code.",
                weight=12.0,
            )
        )

    obf_score = min(
        100.0,
        caret_count * 5.0
        + slice_count * 8.0
        + subst_count * 6.0
        + quote_split_count * 7.0
        + long_line_count * 12.0
        + (20.0 if len(single_char_set_lines) >= 6 else 0.0)
        + (15.0 if symbol_ratio > 0.42 and len(non_ws) > 80 else 0.0),
    )

    summary = ObfuscationSummary(
        detected=bool(techniques),
        obfuscation_score=round(obf_score, 2),
        techniques=sorted(techniques),
        caret_escape_count=caret_count,
        var_slicing_count=slice_count,
        var_substitution_count=subst_count,
        quote_splitting_count=quote_split_count,
        long_line_count=long_line_count,
        symbol_ratio=symbol_ratio,
    )
    return summary, findings
