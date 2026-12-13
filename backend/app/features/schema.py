"""Versioned Feature Schema for BatchGuard AI Machine Learning pipeline.

Ensures identical feature order, dimensionality, and semantics between VMware
training and Host inference.
"""

import hashlib
import json
import math
from typing import Any

FEATURE_SCHEMA_VERSION = "1.0.0"

FEATURE_GROUPS: dict[str, list[str]] = {
    "command_frequency": [
        "cmd_total_count",
        "cmd_unique_count",
        "cmd_powershell_count",
        "cmd_cmd_count",
        "cmd_reg_count",
        "cmd_net_count",
        "cmd_del_count",
        "cmd_copy_move_count",
    ],
    "command_categories": [
        "cat_powershell_findings",
        "cat_network_findings",
        "cat_persistence_findings",
        "cat_defense_evasion_findings",
        "cat_registry_findings",
        "cat_process_exec_findings",
    ],
    "string_features": [
        "char_count",
        "shannon_entropy",
        "base64_candidate_count",
        "decoded_base64_count",
        "suspicious_keyword_count",
        "file_path_count",
    ],
    "url_ip_features": [
        "url_count",
        "ip_count",
        "domain_count",
        "registry_key_count",
    ],
    "obfuscation_features": [
        "obf_detected",
        "obf_score",
        "caret_escape_count",
        "var_slicing_count",
        "var_substitution_count",
        "quote_splitting_count",
        "symbol_ratio",
    ],
    "script_structure_features": [
        "total_lines",
        "non_empty_lines",
        "comment_ratio",
        "label_count",
        "env_vars_defined_count",
        "uses_delayed_expansion",
        "max_line_length",
    ],
    "behavior_features": [
        "cat_file_ops_findings",
        "cat_recon_findings",
        "cat_credential_findings",
        "correlation_count",
    ],
    "suspicious_pattern_features": [
        "static_risk_score",
        "high_severity_findings",
        "critical_severity_findings",
        "total_findings",
    ],
}

FEATURE_NAMES: tuple[str, ...] = tuple(
    name for group in FEATURE_GROUPS.values() for name in group
)
FEATURE_DIMENSION: int = len(FEATURE_NAMES)


def get_feature_schema_hash() -> str:
    """Deterministic SHA-256 fingerprint of the ordered feature list and version."""
    payload = json.dumps(
        {"version": FEATURE_SCHEMA_VERSION, "features": list(FEATURE_NAMES)},
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def get_feature_schema_metadata() -> dict[str, Any]:
    """Return versioned metadata describing the feature extractor schema."""
    return {
        "schema_version": FEATURE_SCHEMA_VERSION,
        "schema_sha256": get_feature_schema_hash(),
        "dimension": FEATURE_DIMENSION,
        "groups": FEATURE_GROUPS,
        "feature_names": list(FEATURE_NAMES),
    }


def validate_feature_vector(vector: list[float]) -> None:
    """Validate that an extracted feature vector matches schema dimension and finiteness."""
    if len(vector) != FEATURE_DIMENSION:
        raise ValueError(
            f"Feature dimension mismatch: expected {FEATURE_DIMENSION}, got {len(vector)}."
        )
    for idx, val in enumerate(vector):
        if not isinstance(val, (int, float)) or math.isnan(val) or math.isinf(val):
            raise ValueError(
                f"Invalid non-finite feature value at index {idx} ({FEATURE_NAMES[idx]}): {val}"
            )
