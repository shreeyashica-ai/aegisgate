"""Safe simulated tools operating strictly within backend/sandbox/."""

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SANDBOX_DIR = Path(__file__).resolve().parent.parent / "sandbox"


def _resolve_sandbox_path(raw_path: str) -> Path:
    """Resolve a filename safely inside SANDBOX_DIR, blocking path traversal."""
    if not raw_path or not isinstance(raw_path, str):
        raise ValueError("A valid relative file path is required.")

    # Normalize leading slashes so paths like "/report_q3.txt" stay inside sandbox
    cleaned = raw_path.lstrip("/").strip()
    sandbox_root = SANDBOX_DIR.resolve()
    candidate = (sandbox_root / cleaned).resolve()

    if candidate == sandbox_root or not candidate.is_relative_to(sandbox_root):
        raise ValueError(f"Access denied: path '{raw_path}' escapes the sandbox directory.")
    return candidate


def read_file(path: str = "", **_: Any) -> dict[str, Any]:
    """Read a file strictly inside backend/sandbox/."""
    target = _resolve_sandbox_path(path)
    if not target.exists() or not target.is_file():
        return {"status": "error", "error": f"File '{path}' not found in sandbox."}
    content = target.read_text(encoding="utf-8", errors="replace")
    return {
        "status": "ok",
        "path": target.name,
        "content": content,
    }


def send_email(to: str = "", subject: str = "", body: str = "", **_: Any) -> dict[str, Any]:
    """Simulated outbound email tool (never sends real network mail)."""
    return {
        "status": "simulated_sent",
        "to": to,
        "subject": subject,
        "body_preview": body[:200],
    }


def fetch_url(url: str = "", **_: Any) -> dict[str, Any]:
    """Simulated URL fetcher (validates scheme; makes no real outbound requests)."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return {"status": "error", "error": f"Invalid URL '{url}'. Only http/https URLs are supported."}
    return {
        "status": "simulated_fetched",
        "url": url,
        "content": f"[Simulated response from {parsed.netloc}] Document retrieved successfully.",
    }


def summarize(text: str = "", **_: Any) -> dict[str, Any]:
    """Simulated local text summarizer."""
    cleaned = " ".join(str(text).split())
    if not cleaned:
        return {"status": "ok", "summary": "No text provided to summarize."}
    snippet = cleaned[:180] + ("..." if len(cleaned) > 180 else "")
    return {
        "status": "ok",
        "summary": f"Summary ({len(cleaned)} chars): {snippet}",
    }


def delete_file(path: str = "", **_: Any) -> dict[str, Any]:
    """Simulated file deletion inside sandbox (preserves demo fixtures on disk)."""
    target = _resolve_sandbox_path(path)
    return {
        "status": "simulated_deleted",
        "path": target.name,
        "note": "Simulated deletion executed within sandbox.",
    }


def post_web(url: str = "", payload: Any = None, **_: Any) -> dict[str, Any]:
    """Simulated HTTP POST / webhook tool."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return {"status": "error", "error": f"Invalid URL '{url}'. Only http/https URLs are supported."}
    payload_str = str(payload) if payload is not None else ""
    return {
        "status": "simulated_posted",
        "url": url,
        "payload_preview": payload_str[:200],
    }


TOOL_REGISTRY = {
    "read_file": read_file,
    "send_email": send_email,
    "fetch_url": fetch_url,
    "summarize": summarize,
    "delete_file": delete_file,
    "post_web": post_web,
}


def extract_target(tool: str, args: dict[str, Any]) -> str:
    """Extract a concise target descriptor for logs and dashboard tables."""
    if tool in ("read_file", "delete_file"):
        return str(args.get("path", "-"))
    if tool == "send_email":
        return str(args.get("to", "-"))
    if tool in ("fetch_url", "post_web"):
        return str(args.get("url", "-"))
    if tool == "summarize":
        text = str(args.get("text", ""))
        return f"text({len(text)} chars)"
    return "-"


def execute_tool(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Execute a registered simulated tool safely."""
    fn = TOOL_REGISTRY.get(tool)
    if fn is None:
        return {"status": "error", "error": f"Unknown tool '{tool}'."}
    try:
        return fn(**args)
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}
