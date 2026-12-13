"""Deterministic Feature Extractor shared identically between Training and Inference."""

from app.features.schema import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    validate_feature_vector,
)
from app.static_analysis.analyzer import run_static_analysis
from app.static_analysis.schemas import StaticAnalysisReport


def extract_features_dict(
    script_text: str,
    static_report: StaticAnalysisReport | None = None,
) -> dict[str, float]:
    """Extract named numerical features from a Windows Batch script."""
    report = static_report if static_report is not None else run_static_analysis(script_text)

    cmd_counts = report.command_counts
    total_cmds = sum(cmd_counts.values())
    unique_cmds = len(cmd_counts)

    def _cmd_sum(keys: tuple[str, ...]) -> float:
        return float(sum(v for k, v in cmd_counts.items() if k in keys))

    beh = report.behavior_categories
    st = report.structure
    obf = report.obfuscation
    strs = report.strings

    total_lines = float(st.get("total_lines", 0))
    non_empty = float(st.get("non_empty_lines", 0))
    comment_lines = float(st.get("comment_lines", 0))
    comment_ratio = round(comment_lines / non_empty, 4) if non_empty > 0 else 0.0

    high_sev = sum(1 for f in report.findings if f.severity == "high")
    crit_sev = sum(1 for f in report.findings if f.severity == "critical")

    features: dict[str, float] = {
        # Command Frequency
        "cmd_total_count": float(total_cmds),
        "cmd_unique_count": float(unique_cmds),
        "cmd_powershell_count": _cmd_sum(("powershell", "powershell.exe", "pwsh", "pwsh.exe")),
        "cmd_cmd_count": _cmd_sum(("cmd", "cmd.exe")),
        "cmd_reg_count": _cmd_sum(("reg", "reg.exe", "regedit", "regedit.exe")),
        "cmd_net_count": _cmd_sum(("net", "net.exe", "netsh", "netsh.exe", "curl", "curl.exe", "certutil", "certutil.exe", "bitsadmin", "bitsadmin.exe")),
        "cmd_del_count": _cmd_sum(("del", "erase", "rd", "rmdir")),
        "cmd_copy_move_count": _cmd_sum(("copy", "xcopy", "robocopy", "move")),
        # Command Categories
        "cat_powershell_findings": float(beh.get("powershell", 0)),
        "cat_network_findings": float(beh.get("network", 0)),
        "cat_persistence_findings": float(beh.get("persistence", 0)),
        "cat_defense_evasion_findings": float(beh.get("defense_evasion", 0)),
        "cat_registry_findings": float(beh.get("registry", 0)),
        "cat_process_exec_findings": float(beh.get("process_execution", 0)),
        # String Features
        "char_count": float(len(script_text)),
        "shannon_entropy": float(strs.shannon_entropy),
        "base64_candidate_count": float(len(strs.base64_candidates)),
        "decoded_base64_count": float(len(strs.decoded_base64_previews)),
        "suspicious_keyword_count": float(len(strs.suspicious_keywords)),
        "file_path_count": float(len(strs.file_paths)),
        # URL / IP Features
        "url_count": float(len(strs.urls)),
        "ip_count": float(len(strs.ips)),
        "domain_count": float(len(strs.domains)),
        "registry_key_count": float(len(strs.registry_keys)),
        # Obfuscation Features
        "obf_detected": 1.0 if obf.detected else 0.0,
        "obf_score": float(obf.obfuscation_score),
        "caret_escape_count": float(obf.caret_escape_count),
        "var_slicing_count": float(obf.var_slicing_count),
        "var_substitution_count": float(obf.var_substitution_count),
        "quote_splitting_count": float(obf.quote_splitting_count),
        "symbol_ratio": float(obf.symbol_ratio),
        # Script Structure Features
        "total_lines": total_lines,
        "non_empty_lines": non_empty,
        "comment_ratio": comment_ratio,
        "label_count": float(st.get("label_count", 0)),
        "env_vars_defined_count": float(st.get("env_vars_defined_count", 0)),
        "uses_delayed_expansion": 1.0 if st.get("uses_delayed_expansion", False) else 0.0,
        "max_line_length": float(st.get("max_line_length", 0)),
        # Behavior Features
        "cat_file_ops_findings": float(beh.get("file_ops", 0)),
        "cat_recon_findings": float(beh.get("reconnaissance", 0)),
        "cat_credential_findings": float(beh.get("credential_access", 0)),
        "correlation_count": float(len(report.correlations)),
        # Suspicious Pattern Features
        "static_risk_score": float(report.risk_score),
        "high_severity_findings": float(high_sev),
        "critical_severity_findings": float(crit_sev),
        "total_findings": float(len(report.findings)),
    }
    return features


def extract_feature_vector(
    script_text: str,
    static_report: StaticAnalysisReport | None = None,
) -> list[float]:
    """Extract ordered numeric feature vector conforming to FEATURE_SCHEMA_VERSION."""
    feat_dict = extract_features_dict(script_text, static_report=static_report)
    vector = [float(feat_dict[name]) for name in FEATURE_NAMES]
    validate_feature_vector(vector)
    return vector


class BatchFeatureExtractor:
    """Stateless wrapper exposing schema metadata and batch feature extraction."""

    schema_version: str = FEATURE_SCHEMA_VERSION
    feature_names: tuple[str, ...] = FEATURE_NAMES

    def transform_one(
        self,
        script_text: str,
        static_report: StaticAnalysisReport | None = None,
    ) -> list[float]:
        return extract_feature_vector(script_text, static_report=static_report)

    def transform_many(self, scripts: list[str]) -> list[list[float]]:
        return [extract_feature_vector(s) for s in scripts]
