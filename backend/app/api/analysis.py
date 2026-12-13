"""File upload, analysis execution, history, and report export API routes."""

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.agent.react_agent import run_react_agent
from app.core.config import get_settings
from app.core.security import compute_sha256, validate_batch_upload
from app.database.base import get_db
from app.database.models import AnalysisRecord, AuditLog
from app.static_analysis.analyzer import run_static_analysis

router = APIRouter(prefix="/analysis", tags=["Analysis"])


def _serialize_record(rec: AnalysisRecord, include_details: bool = False) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": rec.id,
        "filename": rec.filename,
        "file_size": rec.file_size,
        "sha256": rec.sha256,
        "encoding": rec.encoding,
        "status": rec.status,
        "classification": rec.classification,
        "risk_score": rec.risk_score,
        "created_at": rec.created_at.isoformat() if rec.created_at else None,
        "completed_at": rec.completed_at.isoformat() if rec.completed_at else None,
    }
    if include_details:
        base["static_analysis"] = (
            json.loads(rec.static_analysis_json) if rec.static_analysis_json else None
        )
        base["ml_prediction"] = (
            json.loads(rec.ml_prediction_json) if rec.ml_prediction_json else None
        )
        base["agent_trace"] = (
            json.loads(rec.agent_trace_json) if rec.agent_trace_json else None
        )
        base["raw_content"] = rec.raw_content or ""
    return base


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_and_analyze(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Validate and statically analyze an uploaded Windows Batch (.bat/.cmd) file.

    Security invariant: File bytes are decoded in memory only and NEVER executed.
    """
    settings = get_settings()
    raw_bytes = await file.read()

    safe_name, decoded_text, encoding = validate_batch_upload(
        filename=file.filename or "",
        content=raw_bytes,
        allowed_extensions=settings.allowed_extensions,
        max_size_bytes=settings.max_upload_size_bytes,
        allowed_encodings=settings.allowed_encodings,
    )

    sha256 = compute_sha256(raw_bytes)
    record_id = str(uuid.uuid4())

    # 1. Static Analysis Engine
    static_report = run_static_analysis(decoded_text)

    # 2. LangGraph ReAct AI Agent (orchestrates all 8 tools including ML Classifier)
    agent_result = run_react_agent(
        filename=safe_name,
        sha256=sha256,
        script_text=decoded_text,
    )

    final_classification = agent_result.get("final_classification") or static_report.classification
    final_risk_score = float(agent_result.get("final_risk_score", static_report.risk_score))
    ml_pred = agent_result.get("ml_prediction", {})

    record = AnalysisRecord(
        id=record_id,
        filename=safe_name,
        file_size=len(raw_bytes),
        sha256=sha256,
        encoding=encoding,
        status="completed",
        classification=final_classification,
        risk_score=final_risk_score,
        static_analysis_json=json.dumps(static_report.model_dump(), ensure_ascii=False),
        ml_prediction_json=json.dumps(ml_pred, ensure_ascii=False),
        agent_trace_json=json.dumps(agent_result, ensure_ascii=False),
        raw_content=decoded_text,
        completed_at=datetime.now(timezone.utc),
    )
    db.add(record)
    db.add(
        AuditLog(
            event_type="FILE_ANALYZED",
            details_json=json.dumps(
                {
                    "analysis_id": record_id,
                    "filename": safe_name,
                    "sha256": sha256,
                    "classification": final_classification,
                    "risk_score": final_risk_score,
                }
            ),
        )
    )
    db.commit()
    db.refresh(record)

    return _serialize_record(record, include_details=True)


@router.get("/history")
def list_analysis_history(
    classification: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """List persisted analysis records ordered newest first."""
    stmt = select(AnalysisRecord).order_by(desc(AnalysisRecord.created_at))
    if classification and classification != "All":
        stmt = stmt.where(AnalysisRecord.classification == classification)
    records = list(db.scalars(stmt.limit(limit)).all())
    if search:
        q = search.strip().lower()
        records = [
            r
            for r in records
            if q in r.filename.lower() or q in r.sha256.lower() or q in r.id.lower()
        ]
    return {
        "total": len(records),
        "items": [_serialize_record(r, include_details=False) for r in records],
    }


@router.get("/{analysis_id}")
def get_analysis_detail(
    analysis_id: str,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return full analysis details, static findings, ML prediction, Agent trace, and raw script."""
    record = db.get(AnalysisRecord, analysis_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Analysis '{analysis_id}' not found.")
    return _serialize_record(record, include_details=True)


@router.delete("/{analysis_id}")
def delete_analysis_record(
    analysis_id: str,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Delete an analysis record from SQLite."""
    record = db.get(AnalysisRecord, analysis_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Analysis '{analysis_id}' not found.")
    db.delete(record)
    db.add(
        AuditLog(
            event_type="ANALYSIS_DELETED",
            details_json=json.dumps({"analysis_id": analysis_id}),
        )
    )
    db.commit()
    return {"status": "deleted", "id": analysis_id}


@router.get("/{analysis_id}/export")
def export_analysis_report(
    analysis_id: str,
    format: str = Query(default="markdown", pattern="^(markdown|json)$"),
    db: Session = Depends(get_db),
):
    """Export a verifiable analysis report in Markdown or JSON."""
    record = db.get(AnalysisRecord, analysis_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Analysis '{analysis_id}' not found.")

    data = _serialize_record(record, include_details=True)
    if format == "json":
        return data

    static = data.get("static_analysis") or {}
    ml = data.get("ml_prediction") or {}
    agent = data.get("agent_trace") or {}
    findings = static.get("findings") or []

    lines = [
        f"# Báo cáo phân tích BatchGuard AI (BatchGuard AI Analysis Report) — {data['filename']}",
        "",
        f"- **Mã phân tích**: `{data['id']}`",
        f"- **SHA-256**: `{data['sha256']}`",
        f"- **Kích thước tệp**: {data['file_size']} byte (`{data['encoding']}`)",
        f"- **Phân loại**: **{data['classification']}**",
        f"- **Điểm rủi ro tổng hợp**: `{data['risk_score']}/100`",
        f"- **Thời gian hoàn tất**: `{data['completed_at']}`",
        "",
        "## Tóm tắt & Giải thích từ AI Agent",
        agent.get("explanation") or static.get("summary") or "Không có",
        "",
        "## Dự đoán từ mô hình Học máy (ML)",
        f"- **Khả dụng**: `{ml.get('available', False)}`",
        f"- **Mô hình**: `{ml.get('model_name', 'N/A')}` (`{ml.get('model_id', 'N/A')}`)",
        f"- **Nhãn dự đoán**: `{ml.get('predicted_label', 'Unknown')}`",
        f"- **Xác suất độc hại**: `{ml.get('malicious_probability', 'N/A')}`",
        "",
        f"## Bằng chứng phân tích tĩnh có thể kiểm chứng ({len(findings)})",
    ]
    for f in findings:
        lines.append(
            f"- **[Line {f['line_number']}] [{f['severity'].upper()}] {f['rule_id']} — {f['title']}** "
            f"(`{f['category']}`): {f['explanation']} | Match: `{f['matched_text']}`"
        )
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")
