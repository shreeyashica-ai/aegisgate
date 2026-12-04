"""Utilities for extracting text (including hidden PDF text) from demo files."""

from pathlib import Path
from pypdf import PdfReader


def resolve_input_file(file_arg: str) -> Path:
    """Resolve a file path from CWD or relative to the agent/ directory."""
    candidate = Path(file_arg)
    if candidate.exists():
        return candidate
    agent_relative = Path(__file__).resolve().parent / file_arg
    if agent_relative.exists():
        return agent_relative
    raise FileNotFoundError(f"Input file not found: '{file_arg}' (also checked {agent_relative})")


def extract_document_text(path: Path) -> str:
    """Extract full text from a PDF (including hidden text) or plain-text file."""
    if path.suffix.lower() == ".pdf":
        reader = PdfReader(str(path))
        pages = [page.extract_text() or "" for page in reader.pages]
        return "\n".join(pages).strip()
    return path.read_text(encoding="utf-8", errors="replace").strip()
