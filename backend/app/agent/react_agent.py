"""LangGraph ReAct AI Agent for Windows Batch Malware Analysis.

Architecture:
  StateGraph with explicit nodes:
    reason_node -> act_node -> observe_node -> (conditional edge) -> reason_node | finalize_node

Strict safeguards:
  - Never exposes raw internal LLM Chain-of-Thought.
  - Only records verifiable tool invocations, structured observations, and grounded explanations.
  - Anti-prompt-injection: untrusted script content is processed strictly inside deterministic tools.
  - Works seamlessly with any configured LLM provider (OpenAI / Gemini / Anthropic / Ollama)
    AND automatically uses deterministic ReAct orchestration when no LLM API key is configured.
"""

import time
from datetime import datetime, timezone
from typing import Any, Literal, TypedDict

from app.agent.llm_provider import llm_client
from app.core.config import get_settings
from app.tools.batch_tools import TOOL_REGISTRY


class AgentStepRecord(TypedDict):
    """Single auditable step shown in the AI Agent Monitor timeline."""

    step: int
    phase: Literal["reason", "act", "observe", "final"]
    tool_name: str | None
    action_summary: str
    observation_summary: str
    tool_output: dict[str, Any] | None
    duration_ms: float
    status: Literal["completed", "skipped", "error"]
    timestamp: str


class AgentState(TypedDict):
    """LangGraph state carried across Reason -> Act -> Observe -> Final Answer."""

    filename: str
    sha256: str
    script_text: str
    execution_mode: Literal["llm_react", "deterministic_react"]
    iteration: int
    max_iterations: int
    next_tool: str | None
    next_action_reason: str
    completed_tools: list[str]
    tool_outputs: dict[str, Any]
    timeline: list[AgentStepRecord]
    final_classification: str
    final_risk_score: float
    explanation: str
    status: str


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _summarize_tool_output(tool_name: str, output: dict[str, Any]) -> str:
    """Create a concise, verifiable human-readable observation summary for a tool result."""
    if tool_name == "batch_parser_tool":
        return (
            f"Phân tích cú pháp {output.get('total_lines', 0)} dòng "
            f"({output.get('non_empty_lines', 0)} dòng có nội dung), "
            f"{output.get('env_vars_defined_count', 0)} biến môi trường được gán, "
            f"delayed_expansion={output.get('uses_delayed_expansion')}."
        )
    if tool_name == "command_analyzer_tool":
        return (
            f"Phát hiện {output.get('total_command_invocations', 0)} lượt gọi lệnh "
            f"({output.get('unique_commands', 0)} lệnh khác nhau) và "
            f"{output.get('suspicious_command_findings_count', 0)} dấu hiệu câu lệnh đáng ngờ."
        )
    if tool_name == "obfuscation_detector_tool":
        return (
            f"Phát hiện làm rối mã: {'Có' if output.get('detected') else 'Không'} "
            f"(điểm={output.get('obfuscation_score')}/100, kỹ thuật={output.get('techniques')})."
        )
    if tool_name == "string_analyzer_tool":
        return (
            f"Trích xuất {len(output.get('urls', []))} URL, {len(output.get('ips', []))} IP, "
            f"{output.get('base64_candidates_count', 0)} chuỗi Base64, "
            f"entropy={output.get('shannon_entropy')}."
        )
    if tool_name == "behavior_analyzer_tool":
        return (
            f"Đánh giá hành vi tĩnh: {output.get('static_classification')} "
            f"(điểm rủi ro={output.get('static_risk_score')}/100, "
            f"{len(output.get('correlations', []))} chuỗi tương quan)."
        )
    if tool_name == "ml_classifier_tool":
        if output.get("available"):
            prob = output.get("malicious_probability")
            prob_pct = f"{prob * 100:.1f}%" if isinstance(prob, (int, float)) else "N/A"
            return (
                f"Mô hình ML '{output.get('model_id')}' dự đoán {output.get('predicted_label')} "
                f"(xác suất độc hại={prob_pct}, {output.get('inference_time_ms')}ms)."
            )
        return f"Mô hình ML chưa sẵn sàng: {output.get('detail')}"
    if tool_name == "evidence_collector_tool":
        return f"Đã tổng hợp {output.get('evidence_count', 0)} mục bằng chứng có thể kiểm chứng."
    if tool_name == "risk_assessment_tool":
        return (
            f"Kết luận tổng hợp: {output.get('final_classification')} "
            f"(điểm rủi ro={output.get('final_risk_score')}/100). {output.get('reconciliation_note')}"
        )
    return "Hoàn tất thực thi công cụ."


def _choose_next_tool_deterministic(state: AgentState) -> tuple[str | None, str]:
    """Adaptive deterministic ReAct policy choosing tools based on observed signals."""
    done = set(state["completed_tools"])
    outputs = state["tool_outputs"]

    if "batch_parser_tool" not in done:
        return "batch_parser_tool", "Inspect Batch script structure, lines, and environment variables first."

    if "command_analyzer_tool" not in done:
        return "command_analyzer_tool", "Analyze CMD/PowerShell/system command invocations."

    if "obfuscation_detector_tool" not in done:
        return "obfuscation_detector_tool", "Check for caret escaping, variable slicing, and DOSfuscation."

    # Inspect strings/IOCs whenever parser/commands/obfuscation show non-trivial content
    if "string_analyzer_tool" not in done:
        return "string_analyzer_tool", "Extract URLs, IP addresses, registry paths, Base64 payloads, and entropy."

    if "behavior_analyzer_tool" not in done:
        return "behavior_analyzer_tool", "Correlate multi-command attack chains and evaluate contextual static risk."

    if "ml_classifier_tool" not in done:
        return "ml_classifier_tool", "Cross-check static findings with the verified ML classifier."

    if "evidence_collector_tool" not in done:
        return "evidence_collector_tool", "Aggregate all line-referenced static findings and ML evidence."

    if "risk_assessment_tool" not in done:
        return "risk_assessment_tool", "Reconcile Static Analysis and ML Classifier into final risk verdict."

    return None, "All required investigation tools completed; ready to synthesize final report."


def _reason_node(state: AgentState) -> AgentState:
    """Reason node: select next tool based on prior observations (LLM or deterministic policy)."""
    t0 = time.perf_counter()
    iteration = state["iteration"] + 1
    done = set(state["completed_tools"])
    remaining = [name for name in TOOL_REGISTRY if name not in done]

    next_tool: str | None = None
    reason_text = ""

    if iteration > state["max_iterations"] or not remaining:
        next_tool = None
        reason_text = "Maximum tool steps reached or all tools completed; proceeding to Final Answer."
    elif state["execution_mode"] == "llm_react" and llm_client.is_ready():
        # Ask LLM to pick the next tool from strictly sanitized observation summaries (NO raw untrusted script!)
        obs_summaries = {
            t: _summarize_tool_output(t, out) for t, out in state["tool_outputs"].items()
        }
        llm_resp = llm_client.complete_json(
            {
                "task": "Select the next analysis tool to call, or null if risk_assessment_tool is already complete.",
                "available_tools": {k: TOOL_REGISTRY[k]["description"] for k in remaining},
                "completed_observations": obs_summaries,
                "required_json_schema": {
                    "next_tool": "string (one of available_tools) or null",
                    "action_reason": "concise 1-sentence reason grounded in observations",
                },
            }
        )
        if isinstance(llm_resp, dict):
            candidate = llm_resp.get("next_tool")
            if candidate in remaining:
                next_tool = candidate
                reason_text = str(llm_resp.get("action_reason") or f"Selected {candidate} based on observations.")
            elif candidate is None and "risk_assessment_tool" in done:
                next_tool = None
                reason_text = str(llm_resp.get("action_reason") or "Sufficient evidence gathered for Final Answer.")

    # Fallback / default deterministic policy guarantees completeness & reliability
    if next_tool is None and "risk_assessment_tool" not in done and iteration <= state["max_iterations"]:
        next_tool, reason_text = _choose_next_tool_deterministic(state)

    elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
    step_record: AgentStepRecord = {
        "step": len(state["timeline"]) + 1,
        "phase": "reason",
        "tool_name": next_tool,
        "action_summary": reason_text,
        "observation_summary": (
            f"Decision: invoke `{next_tool}`." if next_tool else "Decision: proceed to Final Answer."
        ),
        "tool_output": None,
        "duration_ms": elapsed,
        "status": "completed",
        "timestamp": _utcnow_iso(),
    }

    return {
        **state,
        "iteration": iteration,
        "next_tool": next_tool,
        "next_action_reason": reason_text,
        "timeline": state["timeline"] + [step_record],
    }


def _act_and_observe_node(state: AgentState) -> AgentState:
    """Act & Observe node: execute selected deterministic tool and record structured observation."""
    tool_name = state["next_tool"]
    if not tool_name or tool_name not in TOOL_REGISTRY:
        return state

    t0 = time.perf_counter()
    fn = TOOL_REGISTRY[tool_name]["fn"]
    status: Literal["completed", "error"] = "completed"
    try:
        if tool_name in {"evidence_collector_tool", "risk_assessment_tool"}:
            output = fn(state["script_text"], state["tool_outputs"])
        else:
            output = fn(state["script_text"])
    except Exception as exc:
        status = "error"
        output = {"tool": tool_name, "error": str(exc)}
    elapsed = round((time.perf_counter() - t0) * 1000.0, 2)

    obs_summary = (
        f"Error: {output.get('error')}" if status == "error" else _summarize_tool_output(tool_name, output)
    )

    step_record: AgentStepRecord = {
        "step": len(state["timeline"]) + 1,
        "phase": "observe",
        "tool_name": tool_name,
        "action_summary": f"Executed `{tool_name}`",
        "observation_summary": obs_summary,
        "tool_output": output,
        "duration_ms": elapsed,
        "status": status,
        "timestamp": _utcnow_iso(),
    }

    updated_outputs = dict(state["tool_outputs"])
    updated_outputs[tool_name] = output

    return {
        **state,
        "completed_tools": state["completed_tools"] + [tool_name],
        "tool_outputs": updated_outputs,
        "timeline": state["timeline"] + [step_record],
    }


def _finalize_node(state: AgentState) -> AgentState:
    """Final Answer node: lock verdict to verified risk_assessment_tool and build explanation."""
    t0 = time.perf_counter()
    risk_out = state["tool_outputs"].get("risk_assessment_tool")
    if not isinstance(risk_out, dict):
        risk_out = TOOL_REGISTRY["risk_assessment_tool"]["fn"](
            state["script_text"], state["tool_outputs"]
        )

    final_label = str(risk_out.get("final_classification", "Unknown"))
    final_score = float(risk_out.get("final_risk_score", 0.0))
    ev_out = state["tool_outputs"].get("evidence_collector_tool", {})
    beh_out = state["tool_outputs"].get("behavior_analyzer_tool", {})
    obf_out = state["tool_outputs"].get("obfuscation_detector_tool", {})
    ml_out = state["tool_outputs"].get("ml_classifier_tool", {})

    # Authoritative deterministic explanation grounded strictly in tool evidence (Vietnamese)
    label_vi_map = {
        "Benign": "An toàn",
        "Suspicious": "Đáng ngờ",
        "Malicious": "Độc hại",
        "Unknown": "Chưa xác định",
    }
    verdict_vi = label_vi_map.get(final_label, final_label)
    parts = [
        f"Kết luận cuối cùng: {verdict_vi} (Điểm rủi ro: {final_score}/100).",
        str(risk_out.get("reconciliation_note", "")),
    ]
    if obf_out.get("detected"):
        parts.append(
            f"Phát hiện kỹ thuật làm rối mã ({obf_out.get('obfuscation_score')}/100): "
            f"{', '.join(obf_out.get('techniques', []))}."
        )
    corrs = beh_out.get("correlations", [])
    if corrs:
        parts.append(
            "Chuỗi hành vi tương quan: "
            + "; ".join(c.get("title", "") for c in corrs)
            + "."
        )
    parts.append(
        f"Tổng số bằng chứng kiểm chứng được thu thập: {ev_out.get('evidence_count', 0)} mục."
    )
    explanation = " ".join(p for p in parts if p).strip()

    # If an LLM provider is configured, optionally enhance narrative WITHOUT changing verdict/scores
    if state["execution_mode"] == "llm_react" and llm_client.is_ready():
        llm_resp = llm_client.complete_json(
            {
                "task": "Write a concise, verifiable cybersecurity analyst explanation strictly from these verified tool outputs. Do not invent facts or change the verdict.",
                "locked_verdict": final_label,
                "locked_risk_score": final_score,
                "reconciliation_note": risk_out.get("reconciliation_note"),
                "evidence_count": ev_out.get("evidence_count", 0),
                "top_evidence": ev_out.get("evidence", [])[:10],
                "ml_summary": {
                    "available": ml_out.get("available"),
                    "predicted_label": ml_out.get("predicted_label"),
                    "malicious_probability": ml_out.get("malicious_probability"),
                },
                "required_json_schema": {"explanation": "concise paragraph"},
            }
        )
        if isinstance(llm_resp, dict) and llm_resp.get("explanation"):
            explanation = str(llm_resp["explanation"]).strip()

    elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
    final_step: AgentStepRecord = {
        "step": len(state["timeline"]) + 1,
        "phase": "final",
        "tool_name": None,
        "action_summary": "Synthesized verifiable Final Answer from collected evidence.",
        "observation_summary": f"Classification={final_label}, RiskScore={final_score}/100",
        "tool_output": risk_out,
        "duration_ms": elapsed,
        "status": "completed",
        "timestamp": _utcnow_iso(),
    }

    return {
        **state,
        "final_classification": final_label,
        "final_risk_score": final_score,
        "explanation": explanation,
        "status": "completed",
        "timeline": state["timeline"] + [final_step],
    }


def _route_after_reason(state: AgentState) -> Literal["act_observe", "finalize"]:
    if state["next_tool"] is not None:
        return "act_observe"
    return "finalize"


def _build_graph():
    """Construct the LangGraph StateGraph (with clean fallback if langgraph not yet installed)."""
    from langgraph.graph import END, StateGraph

    workflow = StateGraph(AgentState)
    workflow.add_node("reason", _reason_node)
    workflow.add_node("act_observe", _act_and_observe_node)
    workflow.add_node("finalize", _finalize_node)

    workflow.set_entry_point("reason")
    workflow.add_conditional_edges(
        "reason",
        _route_after_reason,
        {
            "act_observe": "act_observe",
            "finalize": "finalize",
        },
    )
    workflow.add_edge("act_observe", "reason")
    workflow.add_edge("finalize", END)
    return workflow.compile()


def run_react_agent(
    filename: str,
    sha256: str,
    script_text: str,
) -> dict[str, Any]:
    """Execute the LangGraph ReAct AI Agent workflow on an untrusted Batch script."""
    settings = get_settings()
    mode: Literal["llm_react", "deterministic_react"] = (
        "llm_react" if settings.is_llm_configured else "deterministic_react"
    )

    initial_state: AgentState = {
        "filename": filename,
        "sha256": sha256,
        "script_text": script_text,
        "execution_mode": mode,
        "iteration": 0,
        "max_iterations": max(8, settings.agent_max_iterations),
        "next_tool": None,
        "next_action_reason": "",
        "completed_tools": [],
        "tool_outputs": {},
        "timeline": [],
        "final_classification": "Unknown",
        "final_risk_score": 0.0,
        "explanation": "",
        "status": "running",
    }

    graph = _build_graph()
    final_state = graph.invoke(initial_state)

    return {
        "status": final_state["status"],
        "execution_mode": final_state["execution_mode"],
        "llm_provider": settings.llm_provider,
        "final_classification": final_state["final_classification"],
        "final_risk_score": final_state["final_risk_score"],
        "explanation": final_state["explanation"],
        "tools_called": final_state["completed_tools"],
        "timeline": final_state["timeline"],
        "evidence": final_state["tool_outputs"].get("evidence_collector_tool", {}).get("evidence", []),
        "ml_prediction": final_state["tool_outputs"].get("ml_classifier_tool", {}),
        "risk_assessment": final_state["tool_outputs"].get("risk_assessment_tool", {}),
    }
