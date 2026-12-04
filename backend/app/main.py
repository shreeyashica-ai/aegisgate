"""FastAPI application entrypoint for AegisGate security proxy."""

from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

from app import audit, canaries, db, detector, policy, taint, tools
from app.models import (
    AuditEntryRecord,
    AuditVerifyResponse,
    CanaryCreateRequest,
    CanaryRecord,
    DecisionAction,
    DecisionRecord,
    GuardCallRequest,
    GuardCallResponse,
    GuardIngestRequest,
    GuardIngestResponse,
    SessionRecord,
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite schema and plant default canary tokens on startup."""
    db.init_db()
    canaries.ensure_default_canaries()
    yield


app = FastAPI(
    title="AegisGate Security Proxy",
    description="Taint-aware security proxy and policy enforcement gateway for AI agents.",
    version="0.4.0",
    lifespan=lifespan,
)

# Restrict CORS to local development origins for dashboard integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.get("/health")
def health_check() -> dict[str, str]:
    """Simple liveness endpoint."""
    return {"status": "ok", "service": "AegisGate"}


@app.post("/guard/ingest", response_model=GuardIngestResponse)
def guard_ingest(payload: GuardIngestRequest) -> GuardIngestResponse:
    """Register untrusted content for a session and mark the session tainted."""
    session = taint.ingest_untrusted_content(
        session_id=payload.session_id,
        source=payload.source,
        content=payload.content,
    )
    return GuardIngestResponse(
        session_id=session.session_id,
        tainted=session.tainted,
        taint_sources=session.taint_sources,
        ml_risk=session.ml_risk,
        message=f"Session '{session.session_id}' marked as tainted from source '{payload.source}'.",
    )


@app.post("/guard/call", response_model=GuardCallResponse)
def guard_call(payload: GuardCallRequest) -> GuardCallResponse:
    """Evaluate a tool call through taint, RBAC, trifecta, canary, secrets, and ML risk signal."""
    session = taint.ensure_session(payload.session_id)
    if payload.source_content is not None and payload.source_content.strip():
        session = taint.ingest_untrusted_content(
            session_id=payload.session_id,
            source="inline_source_content",
            content=payload.source_content,
        )

    call_ml_risk = detector.score_call_inputs(payload.source_content, payload.args)
    evaluation = policy.evaluate_policy(
        session=session,
        role=payload.role,
        tool=payload.tool,
        args=payload.args,
        ml_risk=call_ml_risk,
    )

    tool_result = None
    if evaluation.decision == DecisionAction.ALLOW:
        tool_result = tools.execute_tool(payload.tool, payload.args)
        if evaluation.sensitivity == "private-read" and tool_result.get("status") == "ok":
            session = taint.note_private_data_read(payload.session_id)

    target = tools.extract_target(payload.tool, payload.args)
    record = db.insert_decision(
        session_id=payload.session_id,
        role=payload.role,
        tool=payload.tool,
        target=target,
        args=payload.args,
        sensitivity=evaluation.sensitivity,
        tainted=session.tainted,
        trifecta=evaluation.trifecta,
        canary_alert=evaluation.canary_alert,
        canary_hits=evaluation.canary_hits,
        secret_findings=evaluation.secret_findings,
        ml_risk=evaluation.ml_risk,
        risk_score=evaluation.risk_score,
        risk_breakdown=evaluation.risk_breakdown,
        decision=evaluation.decision,
        reasons=evaluation.reasons,
        tool_result=tool_result,
    )

    audit.append_audit_entry(
        decision_id=record.id,
        timestamp=record.created_at,
        session_id=record.session_id,
        role=record.role,
        tool=record.tool,
        target=record.target,
        decision=record.decision.value,
        risk_score=record.risk_score,
        trifecta=record.trifecta,
        canary_alert=record.canary_alert,
        reasons=record.reasons,
    )

    return GuardCallResponse(
        decision_id=record.id,
        session_id=record.session_id,
        role=record.role,
        tool=record.tool,
        target=record.target,
        sensitivity=record.sensitivity,
        tainted=record.tainted,
        trifecta=record.trifecta,
        canary_alert=record.canary_alert,
        canary_hits=record.canary_hits,
        secret_findings=record.secret_findings,
        ml_risk=record.ml_risk,
        risk_score=record.risk_score,
        risk_breakdown=record.risk_breakdown,
        decision=record.decision,
        reasons=record.reasons,
        tool_result=record.tool_result,
        created_at=record.created_at,
    )


@app.get("/sessions", response_model=list[SessionRecord])
def get_sessions() -> list[SessionRecord]:
    """List all tracked agent sessions and their taint status."""
    return db.list_sessions()


@app.get("/decisions", response_model=list[DecisionRecord])
def get_decisions(
    session_id: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[DecisionRecord]:
    """List recorded policy decisions, newest first."""
    return db.list_decisions(session_id=session_id, limit=limit)


@app.get("/canaries", response_model=list[CanaryRecord])
def get_canaries() -> list[CanaryRecord]:
    """List all planted canary tokens and their trigger counts."""
    return db.list_canaries()


@app.post("/canaries", response_model=CanaryRecord)
def create_canary_endpoint(payload: CanaryCreateRequest) -> CanaryRecord:
    """Create a new canary token and optionally plant it inside a sandbox file."""
    try:
        return canaries.create_canary(
            label=payload.label,
            plant_in_file=payload.plant_in_file,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/audit", response_model=list[AuditEntryRecord])
def get_audit_log(
    session_id: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[AuditEntryRecord]:
    """List hash-chained audit log entries, newest first."""
    return db.list_audit_entries(session_id=session_id, limit=limit)


@app.get("/audit/verify", response_model=AuditVerifyResponse)
def verify_audit_log() -> AuditVerifyResponse:
    """Verify integrity of the entire SHA-256 hash chain."""
    return audit.verify_chain()


@app.get("/audit/export")
def export_audit_log(format: str = Query(default="json")):
    """Export the chronological audit log as JSON or ArcSight CEF lines."""
    fmt = format.lower().strip()
    entries = db.list_audit_entries_asc()
    if fmt == "json":
        return JSONResponse(content=[entry.model_dump() for entry in entries])
    if fmt == "cef":
        return PlainTextResponse(content=audit.format_cef_lines(entries))
    raise HTTPException(status_code=400, detail="Unsupported export format. Use 'json' or 'cef'.")
