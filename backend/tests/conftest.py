"""Pytest fixtures providing isolated SQLite databases and TestClient."""

from pathlib import Path
import sys
import pytest
from fastapi.testclient import TestClient

# Ensure backend/ is importable regardless of pytest invocation directory
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import app  # noqa: E402


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide a FastAPI TestClient backed by an isolated temporary SQLite DB."""
    db_file = tmp_path / "test_aegisgate.db"
    monkeypatch.setenv("AEGISGATE_DB_PATH", str(db_file))
    with TestClient(app) as test_client:
        yield test_client
