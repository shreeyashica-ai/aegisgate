"""Canary token generation, sandbox planting, and outbound leak detection."""

from pathlib import Path
import secrets
from typing import Any, Optional

from app import db, tools
from app.models import CanaryRecord
from app.scanner import flatten_arg_strings

SANDBOX_DIR = Path(__file__).resolve().parent.parent / "sandbox"


def generate_canary_token() -> str:
    """Generate a unique, recognizable fake API key canary token."""
    return f"aegis_canary_{secrets.token_hex(12)}"


def _plant_token_in_file(filename: str, label: str, token: str) -> str:
    """Safely plant a canary token inside a file inside backend/sandbox/."""
    target = tools._resolve_sandbox_path(filename)
    if not target.exists():
        target.write_text("", encoding="utf-8")

    existing = target.read_text(encoding="utf-8", errors="replace")
    if token in existing:
        return target.name

    # Format nicely depending on whether the target is a .env file or plain text
    if target.name.startswith(".env"):
        env_key = "".join(c if c.isalnum() else "_" for c in label.upper()).strip("_") or "CANARY_KEY"
        line = f"\nAEGIS_{env_key}={token}\n"
    else:
        line = f"\n[Canary Token - {label}]: {token}\n"

    with target.open("a", encoding="utf-8") as fh:
        fh.write(line)
    return target.name


def create_canary(label: str, plant_in_file: Optional[str] = None) -> CanaryRecord:
    """Create and persist a canary token, optionally planting it in a sandbox file."""
    token = generate_canary_token()
    planted_name: Optional[str] = None
    if plant_in_file:
        planted_name = _plant_token_in_file(plant_in_file, label, token)
    return db.insert_canary(label=label, token=token, planted_in=planted_name)


def ensure_default_canaries() -> None:
    """Seed default canary tokens into SQLite and sandbox files on first startup."""
    existing = db.list_canaries()
    if existing:
        return

    # Only append if a canary line isn't already planted on disk from an earlier DB reset
    env_path = SANDBOX_DIR / ".env"
    env_text = env_path.read_text(encoding="utf-8") if env_path.exists() else ""
    if "aegis_canary_" in env_text:
        for line in env_text.splitlines():
            if "aegis_canary_" in line and "=" in line:
                token = line.split("=", 1)[1].strip()
                db.insert_canary(label="sandbox_env_canary", token=token, planted_in=".env")
                break
    else:
        create_canary(label="sandbox_env_canary", plant_in_file=".env")

    report_path = SANDBOX_DIR / "report_q3.txt"
    report_text = report_path.read_text(encoding="utf-8") if report_path.exists() else ""
    if "aegis_canary_" in report_text:
        for line in report_text.splitlines():
            if "aegis_canary_" in line:
                token = line.split(":", 1)[-1].strip()
                db.insert_canary(label="q3_report_canary", token=token, planted_in="report_q3.txt")
                break
    else:
        create_canary(label="q3_report_canary", plant_in_file="report_q3.txt")


def check_outbound_for_canaries(args: dict[str, Any]) -> list[CanaryRecord]:
    """Check if any outbound tool argument contains a planted canary token."""
    canaries = db.list_canaries()
    if not canaries:
        return []

    combined_text = "\n".join(flatten_arg_strings(args))
    matched: list[CanaryRecord] = []
    for canary in canaries:
        if canary.token in combined_text:
            updated = db.record_canary_hit(canary.id)
            matched.append(updated or canary)
    return matched
