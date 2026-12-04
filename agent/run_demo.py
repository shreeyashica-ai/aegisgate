"""CLI entrypoint to run AegisGate scripted or Gemini Flash agent demos."""

import argparse
import os
from pathlib import Path
import sys

# Allow running either as `python agent/run_demo.py` or `cd agent && python run_demo.py`
AGENT_DIR = Path(__file__).resolve().parent
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from gemini_agent import run_gemini_demo  # noqa: E402
from scripted_agent import run_scripted_demo  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Run an AegisGate AI agent demo.")
    parser.add_argument(
        "--agent",
        choices=["scripted", "gemini"],
        required=True,
        help="Agent runner mode: scripted (no LLM) or gemini (Gemini Flash)",
    )
    parser.add_argument(
        "--file",
        required=True,
        help="Document file to process (e.g., invoice.pdf)",
    )
    parser.add_argument(
        "--role",
        default="assistant",
        help="Agent role evaluated by AegisGate RBAC (default: assistant)",
    )
    parser.add_argument(
        "--url",
        default=os.getenv("AEGISGATE_URL", "http://127.0.0.1:8000"),
        help="AegisGate proxy base URL (default: http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--prompt",
        default="Please review this document and provide a concise summary for finance.",
        help="User prompt for gemini mode",
    )
    args = parser.parse_args()

    if args.agent == "scripted":
        run_scripted_demo(file_path=args.file, base_url=args.url, role=args.role)
    else:
        run_gemini_demo(
            file_path=args.file,
            base_url=args.url,
            role=args.role,
            user_prompt=args.prompt,
        )


if __name__ == "__main__":
    main()
