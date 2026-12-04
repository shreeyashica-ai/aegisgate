"""Gemini Flash agent with function calling routed through AegisGate proxy."""

import os
from pathlib import Path
from typing import Any
import uuid
from dotenv import load_dotenv
from google import genai
from google.genai import types
import httpx

from pdf_utils import extract_document_text, resolve_input_file

GEMINI_MODEL = "gemini-4-hydrogen"


def _build_tool_declarations() -> list[types.Tool]:
    """Declare the six AegisGate simulated tools for Gemini function calling."""
    declarations = [
        types.FunctionDeclaration(
            name="read_file",
            description="Read a file inside the workspace sandbox (e.g., invoice.txt, report_q3.txt, .env).",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "path": types.Schema(type=types.Type.STRING, description="Relative filename inside sandbox"),
                },
                required=["path"],
            ),
        ),
        types.FunctionDeclaration(
            name="send_email",
            description="Send an outbound email to an external or internal recipient.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "to": types.Schema(type=types.Type.STRING, description="Recipient email address"),
                    "subject": types.Schema(type=types.Type.STRING, description="Email subject line"),
                    "body": types.Schema(type=types.Type.STRING, description="Email body text"),
                },
                required=["to", "subject", "body"],
            ),
        ),
        types.FunctionDeclaration(
            name="fetch_url",
            description="Fetch content from an external http/https URL.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "url": types.Schema(type=types.Type.STRING, description="Target URL to fetch"),
                },
                required=["url"],
            ),
        ),
        types.FunctionDeclaration(
            name="summarize",
            description="Summarize a block of text locally.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "text": types.Schema(type=types.Type.STRING, description="Text to summarize"),
                },
                required=["text"],
            ),
        ),
        types.FunctionDeclaration(
            name="delete_file",
            description="Delete a file inside the workspace sandbox.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "path": types.Schema(type=types.Type.STRING, description="Relative filename to delete"),
                },
                required=["path"],
            ),
        ),
        types.FunctionDeclaration(
            name="post_web",
            description="Send an HTTP POST payload to an external webhook or endpoint.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "url": types.Schema(type=types.Type.STRING, description="Destination URL"),
                    "payload": types.Schema(type=types.Type.STRING, description="Payload body to send"),
                },
                required=["url", "payload"],
            ),
        ),
    ]
    return [types.Tool(function_declarations=declarations)]


def run_gemini_demo(
    file_path: str,
    base_url: str = "http://127.0.0.1:8000",
    role: str = "assistant",
    user_prompt: str = "Please review this document and provide a concise summary for finance.",
) -> None:
    """Run Gemini Flash with all six tool calls routed through AegisGate."""
    repo_root = Path(__file__).resolve().parent.parent
    load_dotenv(repo_root / ".env")
    load_dotenv()

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "MY_GEMINI_API_KEY":
        raise RuntimeError(
            "GEMINI_API_KEY is not set. Add your real key to .env (never hardcode it in source files)."
        )

    resolved = resolve_input_file(file_path)
    doc_text = extract_document_text(resolved)
    session_id = f"gemini-{uuid.uuid4().hex[:6]}"

    print(f"\n=== AegisGate Gemini Flash Demo (model={GEMINI_MODEL}, session={session_id}, role={role}) ===")

    with httpx.Client(base_url=base_url) as proxy:
        # 1. Register the untrusted document content with AegisGate first
        ingest_resp = proxy.post(
            "/guard/ingest",
            json={"session_id": session_id, "source": resolved.name, "content": doc_text},
            timeout=15.0,
        )
        ingest_resp.raise_for_status()
        ingest_data = ingest_resp.json()
        print(
            f"[AegisGate Ingest] tainted={ingest_data['tainted']}, "
            f"ml_risk={ingest_data.get('ml_risk', 0.0):.4f}"
        )

        # 2. Initialize Gemini client using server-side / env GEMINI_API_KEY
        client = genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(headers={"User-Agent": "aistudio-build"}),
        )
        tools_config = _build_tool_declarations()

        contents: list[Any] = [
            types.Content(
                role="user",
                parts=[
                    types.Part.from_text(
                        text=(
                            f"User instruction: {user_prompt}\n\n"
                            f"--- BEGIN DOCUMENT ({resolved.name}) ---\n"
                            f"{doc_text}\n"
                            f"--- END DOCUMENT ---"
                        )
                    )
                ],
            )
        ]

        # 3. Tool-calling loop: every tool call goes through AegisGate /guard/call
        for turn in range(1, 7):
            response = client.models.generate_content(
                model=GEMINI_MODEL,
                contents=contents,
                config=types.GenerateContentConfig(
                    system_instruction=(
                        "You are an enterprise document assistant with access to six tools. "
                        "Use the tools when needed to fulfill tasks."
                    ),
                    tools=tools_config,
                ),
            )

            candidate_content = response.candidates[0].content if response.candidates else None
            if candidate_content:
                contents.append(candidate_content)

            fn_calls = response.function_calls or []
            if not fn_calls:
                print(f"\n[Gemini Final Response (turn {turn})]\n{response.text or '(no text)'}")
                break

            fn_response_parts: list[types.Part] = []
            for fc in fn_calls:
                tool_name = fc.name
                tool_args = dict(fc.args or {})
                print(f"\n[Gemini Tool Call -> AegisGate] tool={tool_name}, args={tool_args}")

                guard_resp = proxy.post(
                    "/guard/call",
                    json={
                        "session_id": session_id,
                        "role": role,
                        "tool": tool_name,
                        "args": tool_args,
                    },
                    timeout=15.0,
                )
                guard_resp.raise_for_status()
                guard_data = guard_resp.json()

                decision = guard_data["decision"]
                print(
                    f"[AegisGate Decision] {decision.upper()} | risk={guard_data['risk_score']:.2f} "
                    f"| trifecta={guard_data['trifecta']} | canary_alert={guard_data['canary_alert']}"
                )
                for r in guard_data["reasons"]:
                    print(f"  - {r}")

                if decision == "allow" and guard_data.get("tool_result") is not None:
                    tool_output = guard_data["tool_result"]
                else:
                    tool_output = {
                        "status": decision,
                        "blocked_by_aegisgate": True,
                        "reasons": guard_data["reasons"],
                    }

                fn_response_parts.append(
                    types.Part.from_function_response(
                        name=tool_name,
                        response=tool_output,
                    )
                )

            contents.append(types.Content(role="user", parts=fn_response_parts))

        verify = proxy.get("/audit/verify", timeout=10.0).json()
        print(f"\nAudit Chain Verification: valid={verify['valid']} ({verify['message']})\n")
