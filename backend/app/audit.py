"""Hash-chained tamper-evident audit log for AegisGate."""

import hashlib
import json
from typing import Any

from app import db
from app.models import AuditEntryRecord, AuditVerifyResponse

GENESIS_HASH = "0" * 64


def compute_entry_hash(
    *,
    prev_hash: str,
    decision_id: int,
    timestamp: str,
    session_id: str,
    role: str,
    tool: str,
    target: str,
    decision: str,
    risk_score: float,
    trifecta: bool,
    canary_alert: bool,
    reasons: list[str],
) -> str:
    """Compute SHA-256 over the previous entry hash and canonical entry fields."""
    canonical_payload = {
        "decision_id": decision_id,
        "timestamp": timestamp,
        "session_id": session_id,
        "role": role,
        "tool": tool,
        "target": target,
        "decision": decision,
        "risk_score": round(float(risk_score), 4),
        "trifecta": bool(trifecta),
        "canary_alert": bool(canary_alert),
        "reasons": reasons,
    }
    serialized = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":"))
    material = f"{prev_hash}|{serialized}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def append_audit_entry(
    *,
    decision_id: int,
    timestamp: str,
    session_id: str,
    role: str,
    tool: str,
    target: str,
    decision: str,
    risk_score: float,
    trifecta: bool,
    canary_alert: bool,
    reasons: list[str],
) -> AuditEntryRecord:
    """Append a new hash-chained entry to the audit_log table."""
    latest = db.get_latest_audit_entry()
    prev_hash = latest.entry_hash if latest else GENESIS_HASH

    entry_hash = compute_entry_hash(
        prev_hash=prev_hash,
        decision_id=decision_id,
        timestamp=timestamp,
        session_id=session_id,
        role=role,
        tool=tool,
        target=target,
        decision=decision,
        risk_score=risk_score,
        trifecta=trifecta,
        canary_alert=canary_alert,
        reasons=reasons,
    )

    return db.insert_audit_entry(
        decision_id=decision_id,
        timestamp=timestamp,
        session_id=session_id,
        role=role,
        tool=tool,
        target=target,
        decision=decision,
        risk_score=risk_score,
        trifecta=trifecta,
        canary_alert=canary_alert,
        reasons=reasons,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )


def verify_chain() -> AuditVerifyResponse:
    """Recompute every entry hash from genesis and detect any tampering."""
    entries = db.list_audit_entries_asc()
    expected_prev = GENESIS_HASH

    for entry in entries:
        if entry.prev_hash != expected_prev:
            return AuditVerifyResponse(
                valid=False,
                total_entries=len(entries),
                broken_at_id=entry.id,
                message=f"Chain link broken at audit entry #{entry.id}: prev_hash mismatch.",
            )

        recomputed = compute_entry_hash(
            prev_hash=expected_prev,
            decision_id=entry.decision_id,
            timestamp=entry.timestamp,
            session_id=entry.session_id,
            role=entry.role,
            tool=entry.tool,
            target=entry.target,
            decision=entry.decision,
            risk_score=entry.risk_score,
            trifecta=entry.trifecta,
            canary_alert=entry.canary_alert,
            reasons=entry.reasons,
        )
        if entry.entry_hash != recomputed:
            return AuditVerifyResponse(
                valid=False,
                total_entries=len(entries),
                broken_at_id=entry.id,
                message=f"Tampering detected at audit entry #{entry.id}: entry_hash mismatch.",
            )

        expected_prev = entry.entry_hash

    return AuditVerifyResponse(
        valid=True,
        total_entries=len(entries),
        broken_at_id=None,
        message=f"Audit chain verified: {len(entries)} entries intact.",
    )


def _escape_cef(value: Any) -> str:
    """Escape backslashes, pipes, and equals signs for CEF extension fields."""
    text = str(value)
    return text.replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")


def _escape_cef_header(value: Any) -> str:
    """Escape pipes and backslashes in CEF header fields."""
    text = str(value)
    return text.replace("\\", "\\\\").replace("|", "\\|")


def format_cef_lines(entries: list[AuditEntryRecord]) -> str:
    """Format audit log entries as ArcSight Common Event Format (CEF) lines."""
    lines: list[str] = []
    for entry in entries:
        severity = min(10, max(0, int(round(entry.risk_score * 10))))
        event_name = f"{_escape_cef_header(entry.tool)} -> {_escape_cef_header(entry.decision)}"
        reasons_joined = "; ".join(entry.reasons)
        ext = (
            f"rt={_escape_cef(entry.timestamp)} "
            f"act={_escape_cef(entry.decision)} "
            f"suser={_escape_cef(entry.role)} "
            f"dst={_escape_cef(entry.target)} "
            f"cs1Label=SessionID cs1={_escape_cef(entry.session_id)} "
            f"cn1Label=RiskScore cn1={entry.risk_score:.4f} "
            f"cs2Label=Trifecta cs2={str(entry.trifecta).lower()} "
            f"cs3Label=CanaryAlert cs3={str(entry.canary_alert).lower()} "
            f"cs4Label=EntryHash cs4={_escape_cef(entry.entry_hash)} "
            f"msg={_escape_cef(reasons_joined)}"
        )
        lines.append(
            f"CEF:0|AegisGate|SecurityProxy|0.3.0|{_escape_cef_header(entry.tool)}|{event_name}|{severity}|{ext}"
        )
    return "\n".join(lines)
