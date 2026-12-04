"""Session taint tracking logic for AegisGate."""

from app import db, detector
from app.models import SessionRecord


def ensure_session(session_id: str) -> SessionRecord:
    """Return an existing session or initialize a clean untainted session."""
    return db.get_or_create_session(session_id)


def ingest_untrusted_content(session_id: str, source: str, content: str) -> SessionRecord:
    """Register untrusted content for a session, mark tainted, and score injection risk."""
    source_label = source.strip() or "untrusted_input"
    tagged_source = f"{source_label} ({len(content)} chars)"
    ml_risk = detector.predict_injection_risk(content)
    return db.mark_session_tainted(session_id=session_id, source=tagged_source, ml_risk=ml_risk)


def note_private_data_read(session_id: str) -> SessionRecord:
    """Record that this session has accessed private/sensitive local data."""
    return db.mark_session_private_read(session_id)
