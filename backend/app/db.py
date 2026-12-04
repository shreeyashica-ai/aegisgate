"""SQLite persistence layer for AegisGate sessions, decisions, and canaries."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Optional

from app.models import (
    AuditEntryRecord,
    CanaryRecord,
    DecisionAction,
    DecisionRecord,
    SessionRecord,
)

BACKEND_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = BACKEND_DIR / "aegisgate.db"


def get_db_path() -> Path:
    """Resolve the SQLite database path, allowing override via AEGISGATE_DB_PATH."""
    override = os.getenv("AEGISGATE_DB_PATH")
    if override:
        return Path(override)
    return DEFAULT_DB_PATH


def get_connection() -> sqlite3.Connection:
    """Open a SQLite connection with row dictionary access enabled."""
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat()


def _ensure_decision_columns(conn: sqlite3.Connection) -> None:
    """Add Step 2 columns if migrating from an existing Step 1 database."""
    existing_cols = {
        row["name"] for row in conn.execute("PRAGMA table_info(decisions)").fetchall()
    }
    migrations = [
        ("trifecta", "INTEGER NOT NULL DEFAULT 0"),
        ("canary_alert", "INTEGER NOT NULL DEFAULT 0"),
        ("canary_hits_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("secret_findings_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("ml_risk", "REAL NOT NULL DEFAULT 0.0"),
        ("risk_score", "REAL NOT NULL DEFAULT 0.0"),
        ("risk_breakdown_json", "TEXT NOT NULL DEFAULT '{}'"),
    ]
    for col_name, col_def in migrations:
        if col_name not in existing_cols:
            conn.execute(f"ALTER TABLE decisions ADD COLUMN {col_name} {col_def}")

    session_cols = {
        row["name"] for row in conn.execute("PRAGMA table_info(sessions)").fetchall()
    }
    if "ml_risk" not in session_cols:
        conn.execute("ALTER TABLE sessions ADD COLUMN ml_risk REAL NOT NULL DEFAULT 0.0")


def init_db() -> None:
    """Create SQLite tables if they do not already exist and apply safe column migrations."""
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                tainted INTEGER NOT NULL DEFAULT 0,
                taint_sources TEXT NOT NULL DEFAULT '[]',
                private_data_read INTEGER NOT NULL DEFAULT 0,
                ml_risk REAL NOT NULL DEFAULT 0.0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                role TEXT NOT NULL,
                tool TEXT NOT NULL,
                target TEXT NOT NULL,
                args_json TEXT NOT NULL,
                sensitivity TEXT NOT NULL,
                tainted INTEGER NOT NULL,
                trifecta INTEGER NOT NULL DEFAULT 0,
                canary_alert INTEGER NOT NULL DEFAULT 0,
                canary_hits_json TEXT NOT NULL DEFAULT '[]',
                secret_findings_json TEXT NOT NULL DEFAULT '[]',
                ml_risk REAL NOT NULL DEFAULT 0.0,
                risk_score REAL NOT NULL DEFAULT 0.0,
                risk_breakdown_json TEXT NOT NULL DEFAULT '{}',
                decision TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                tool_result_json TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        _ensure_decision_columns(conn)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS canaries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT NOT NULL,
                token TEXT NOT NULL UNIQUE,
                planted_in TEXT,
                hit_count INTEGER NOT NULL DEFAULT 0,
                last_triggered_at TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                decision_id INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                session_id TEXT NOT NULL,
                role TEXT NOT NULL,
                tool TEXT NOT NULL,
                target TEXT NOT NULL,
                decision TEXT NOT NULL,
                risk_score REAL NOT NULL,
                trifecta INTEGER NOT NULL DEFAULT 0,
                canary_alert INTEGER NOT NULL DEFAULT 0,
                reasons_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _row_to_session(row: sqlite3.Row) -> SessionRecord:
    return SessionRecord(
        session_id=row["session_id"],
        tainted=bool(row["tainted"]),
        taint_sources=json.loads(row["taint_sources"]),
        private_data_read=bool(row["private_data_read"]),
        ml_risk=float(row["ml_risk"]),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_decision(row: sqlite3.Row) -> DecisionRecord:
    return DecisionRecord(
        id=row["id"],
        session_id=row["session_id"],
        role=row["role"],
        tool=row["tool"],
        target=row["target"],
        args=json.loads(row["args_json"]),
        sensitivity=row["sensitivity"],
        tainted=bool(row["tainted"]),
        trifecta=bool(row["trifecta"]),
        canary_alert=bool(row["canary_alert"]),
        canary_hits=json.loads(row["canary_hits_json"]),
        secret_findings=json.loads(row["secret_findings_json"]),
        ml_risk=float(row["ml_risk"]),
        risk_score=float(row["risk_score"]),
        risk_breakdown=json.loads(row["risk_breakdown_json"]),
        decision=DecisionAction(row["decision"]),
        reasons=json.loads(row["reasons_json"]),
        tool_result=json.loads(row["tool_result_json"]) if row["tool_result_json"] else None,
        created_at=row["created_at"],
    )


def _row_to_canary(row: sqlite3.Row) -> CanaryRecord:
    return CanaryRecord(
        id=row["id"],
        label=row["label"],
        token=row["token"],
        planted_in=row["planted_in"],
        hit_count=int(row["hit_count"]),
        last_triggered_at=row["last_triggered_at"],
        created_at=row["created_at"],
    )


def _row_to_audit(row: sqlite3.Row) -> AuditEntryRecord:
    return AuditEntryRecord(
        id=row["id"],
        decision_id=row["decision_id"],
        timestamp=row["timestamp"],
        session_id=row["session_id"],
        role=row["role"],
        tool=row["tool"],
        target=row["target"],
        decision=row["decision"],
        risk_score=float(row["risk_score"]),
        trifecta=bool(row["trifecta"]),
        canary_alert=bool(row["canary_alert"]),
        reasons=json.loads(row["reasons_json"]),
        prev_hash=row["prev_hash"],
        entry_hash=row["entry_hash"],
    )


def get_session(session_id: str) -> Optional[SessionRecord]:
    """Fetch a single session by ID, or None if it does not exist."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
    return _row_to_session(row) if row else None


def get_or_create_session(session_id: str) -> SessionRecord:
    """Fetch an existing session or create a clean untainted one."""
    existing = get_session(session_id)
    if existing:
        return existing

    now = utc_now_iso()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO sessions (session_id, tainted, taint_sources, private_data_read, ml_risk, created_at, updated_at)
            VALUES (?, 0, '[]', 0, 0.0, ?, ?)
            """,
            (session_id, now, now),
        )
        conn.commit()
    return SessionRecord(
        session_id=session_id,
        tainted=False,
        taint_sources=[],
        private_data_read=False,
        ml_risk=0.0,
        created_at=now,
        updated_at=now,
    )


def mark_session_tainted(session_id: str, source: str, ml_risk: float = 0.0) -> SessionRecord:
    """Mark a session as tainted and record the untrusted source label and max ML risk."""
    session = get_or_create_session(session_id)
    sources = list(session.taint_sources)
    if source not in sources:
        sources.append(source)
    updated_ml_risk = round(max(session.ml_risk, float(ml_risk)), 4)

    now = utc_now_iso()
    with get_connection() as conn:
        conn.execute(
            """
            UPDATE sessions
            SET tainted = 1, taint_sources = ?, ml_risk = ?, updated_at = ?
            WHERE session_id = ?
            """,
            (json.dumps(sources), updated_ml_risk, now, session_id),
        )
        conn.commit()

    return SessionRecord(
        session_id=session_id,
        tainted=True,
        taint_sources=sources,
        private_data_read=session.private_data_read,
        ml_risk=updated_ml_risk,
        created_at=session.created_at,
        updated_at=now,
    )


def mark_session_private_read(session_id: str) -> SessionRecord:
    """Record that the session has read private/sensitive data."""
    session = get_or_create_session(session_id)
    if session.private_data_read:
        return session

    now = utc_now_iso()
    with get_connection() as conn:
        conn.execute(
            """
            UPDATE sessions
            SET private_data_read = 1, updated_at = ?
            WHERE session_id = ?
            """,
            (now, session_id),
        )
        conn.commit()

    return SessionRecord(
        session_id=session_id,
        tainted=session.tainted,
        taint_sources=session.taint_sources,
        private_data_read=True,
        ml_risk=session.ml_risk,
        created_at=session.created_at,
        updated_at=now,
    )


def list_sessions() -> list[SessionRecord]:
    """Return all sessions ordered by most recently updated."""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM sessions ORDER BY updated_at DESC"
        ).fetchall()
    return [_row_to_session(row) for row in rows]


def insert_decision(
    *,
    session_id: str,
    role: str,
    tool: str,
    target: str,
    args: dict[str, Any],
    sensitivity: str,
    tainted: bool,
    trifecta: bool,
    canary_alert: bool,
    canary_hits: list[str],
    secret_findings: list[dict[str, str]],
    ml_risk: float,
    risk_score: float,
    risk_breakdown: dict[str, float],
    decision: DecisionAction,
    reasons: list[str],
    tool_result: Optional[dict[str, Any]],
) -> DecisionRecord:
    """Persist a policy decision and return the stored record."""
    now = utc_now_iso()
    args_json = json.dumps(args)
    canary_hits_json = json.dumps(canary_hits)
    secret_findings_json = json.dumps(secret_findings)
    risk_breakdown_json = json.dumps(risk_breakdown)
    reasons_json = json.dumps(reasons)
    tool_result_json = json.dumps(tool_result) if tool_result is not None else None

    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO decisions (
                session_id, role, tool, target, args_json,
                sensitivity, tainted, trifecta, canary_alert,
                canary_hits_json, secret_findings_json, ml_risk,
                risk_score, risk_breakdown_json,
                decision, reasons_json, tool_result_json, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                role,
                tool,
                target,
                args_json,
                sensitivity,
                int(tainted),
                int(trifecta),
                int(canary_alert),
                canary_hits_json,
                secret_findings_json,
                ml_risk,
                risk_score,
                risk_breakdown_json,
                decision.value,
                reasons_json,
                tool_result_json,
                now,
            ),
        )
        conn.commit()
        decision_id = int(cursor.lastrowid)

    return DecisionRecord(
        id=decision_id,
        session_id=session_id,
        role=role,
        tool=tool,
        target=target,
        args=args,
        sensitivity=sensitivity,
        tainted=tainted,
        trifecta=trifecta,
        canary_alert=canary_alert,
        canary_hits=canary_hits,
        secret_findings=secret_findings,
        ml_risk=ml_risk,
        risk_score=risk_score,
        risk_breakdown=risk_breakdown,
        decision=decision,
        reasons=reasons,
        tool_result=tool_result,
        created_at=now,
    )


def list_decisions(session_id: Optional[str] = None, limit: int = 100) -> list[DecisionRecord]:
    """List recorded decisions newest-first, optionally filtered by session_id."""
    safe_limit = max(1, min(limit, 500))
    with get_connection() as conn:
        if session_id:
            rows = conn.execute(
                "SELECT * FROM decisions WHERE session_id = ? ORDER BY id DESC LIMIT ?",
                (session_id, safe_limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM decisions ORDER BY id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
    return [_row_to_decision(row) for row in rows]


def insert_canary(label: str, token: str, planted_in: Optional[str] = None) -> CanaryRecord:
    """Persist a new canary token record."""
    now = utc_now_iso()
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO canaries (label, token, planted_in, hit_count, last_triggered_at, created_at)
            VALUES (?, ?, ?, 0, NULL, ?)
            """,
            (label, token, planted_in, now),
        )
        conn.commit()
        canary_id = int(cursor.lastrowid)
    return CanaryRecord(
        id=canary_id,
        label=label,
        token=token,
        planted_in=planted_in,
        hit_count=0,
        last_triggered_at=None,
        created_at=now,
    )


def list_canaries() -> list[CanaryRecord]:
    """List all planted canary tokens."""
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM canaries ORDER BY id DESC").fetchall()
    return [_row_to_canary(row) for row in rows]


def record_canary_hit(canary_id: int) -> Optional[CanaryRecord]:
    """Increment hit count and timestamp when a canary token is triggered."""
    now = utc_now_iso()
    with get_connection() as conn:
        conn.execute(
            """
            UPDATE canaries
            SET hit_count = hit_count + 1, last_triggered_at = ?
            WHERE id = ?
            """,
            (now, canary_id),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM canaries WHERE id = ?", (canary_id,)).fetchone()
    return _row_to_canary(row) if row else None


def get_latest_audit_entry() -> Optional[AuditEntryRecord]:
    """Return the most recent audit log entry, or None if the log is empty."""
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    return _row_to_audit(row) if row else None


def insert_audit_entry(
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
    prev_hash: str,
    entry_hash: str,
) -> AuditEntryRecord:
    """Insert a hash-chained audit entry."""
    reasons_json = json.dumps(reasons)
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO audit_log (
                decision_id, timestamp, session_id, role, tool, target,
                decision, risk_score, trifecta, canary_alert,
                reasons_json, prev_hash, entry_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                decision_id,
                timestamp,
                session_id,
                role,
                tool,
                target,
                decision,
                risk_score,
                int(trifecta),
                int(canary_alert),
                reasons_json,
                prev_hash,
                entry_hash,
            ),
        )
        conn.commit()
        entry_id = int(cursor.lastrowid)

    return AuditEntryRecord(
        id=entry_id,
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


def list_audit_entries(session_id: Optional[str] = None, limit: int = 200) -> list[AuditEntryRecord]:
    """List audit entries newest-first, optionally filtered by session_id."""
    safe_limit = max(1, min(limit, 1000))
    with get_connection() as conn:
        if session_id:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE session_id = ? ORDER BY id DESC LIMIT ?",
                (session_id, safe_limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
    return [_row_to_audit(row) for row in rows]


def list_audit_entries_asc() -> list[AuditEntryRecord]:
    """Return all audit entries in chronological order for chain verification and export."""
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
    return [_row_to_audit(row) for row in rows]
