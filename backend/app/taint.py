"""Session taint tracking logic for AegisGate."""

from app import db
from app.models import SessionRecord


def ensure_session(session_id: str) -> SessionRecord:
    """Return an existing session or initialize a clean untainted session."""
    return db.get_or_create_session(session_id)


def ingest_untrusted_content(session_id: str, source: str, content: str) -> SessionRecord:
    """Register untrusted content for a session and mark the session as tainted.

    Any external input (e.g., PDF text, email body, fetched webpage) taints the
    session so downstream sensitive tool calls can be restricted by policy.
    """
    source_label = source.strip() or "untrusted_input"
    # Store source label with character count context for clear auditability
    tagged_source = f"{source_label} ({len(content)} chars)"
    return db.mark_session_tainted(session_id=session_id, source=tagged_source)


def note_private_data_read(session_id: str) -> SessionRecord:
    """Record that this session has accessed private/sensitive local data."""
    return db.mark_session_private_read(session_id)
