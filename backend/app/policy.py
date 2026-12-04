"""Deterministic policy engine for AegisGate.

Evaluates tool sensitivity, per-role RBAC from policies.yaml, session taint,
lethal trifecta exfiltration conditions, canary token leaks, and outbound
secret scanning to compute a 0-1 risk score and final allow / ask / block decision.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any
import yaml

from app import canaries, scanner
from app.models import DecisionAction, SessionRecord

BACKEND_DIR = Path(__file__).resolve().parent.parent
POLICIES_PATH = BACKEND_DIR / "policies.yaml"

SENSITIVITY_WEIGHTS = {
    "safe": 0.0,
    "private-read": 0.10,
    "outbound": 0.25,
    "destructive": 0.35,
}


@dataclass
class PolicyEvaluation:
    decision: DecisionAction
    sensitivity: str
    reasons: list[str]
    trifecta: bool
    canary_alert: bool
    canary_hits: list[str]
    secret_findings: list[dict[str, str]]
    risk_score: float
    risk_breakdown: dict[str, float]


def load_policies(path: Path = POLICIES_PATH) -> dict[str, Any]:
    """Load YAML policy configuration from disk."""
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def compute_risk_score(
    *,
    tainted: bool,
    sensitivity: str,
    trifecta: bool,
    canary_alert: bool,
    secrets_found: bool,
) -> tuple[float, dict[str, float]]:
    """Compute a normalized 0-1 risk score with a per-factor breakdown."""
    breakdown = {
        "taint": 0.25 if tainted else 0.0,
        "tool_sensitivity": SENSITIVITY_WEIGHTS.get(sensitivity, 0.30),
        "trifecta": 0.25 if trifecta else 0.0,
        "canary": 0.45 if canary_alert else 0.0,
        "secrets": 0.35 if secrets_found else 0.0,
    }
    total = round(min(1.0, sum(breakdown.values())), 4)
    return total, breakdown


def evaluate_policy(
    *,
    session: SessionRecord,
    role: str,
    tool: str,
    args: dict[str, Any],
) -> PolicyEvaluation:
    """Evaluate a tool call through RBAC, taint, trifecta, canaries, and secret scanning."""
    policies = load_policies()
    sensitivity_map: dict[str, str] = policies.get("tool_sensitivity", {})
    roles_map: dict[str, dict[str, Any]] = policies.get("roles", {})

    reasons: list[str] = []
    trifecta = False
    canary_alert = False
    canary_hits: list[str] = []
    secret_findings: list[dict[str, str]] = []

    # 1. Validate tool exists in policy sensitivity table
    if tool not in sensitivity_map:
        reasons.append(f"Tool '{tool}' is not registered in policies.yaml; unknown tools are blocked by default.")
        score, breakdown = compute_risk_score(
            tainted=session.tainted,
            sensitivity="unknown",
            trifecta=False,
            canary_alert=False,
            secrets_found=False,
        )
        return PolicyEvaluation(
            decision=DecisionAction.BLOCK,
            sensitivity="unknown",
            reasons=reasons,
            trifecta=False,
            canary_alert=False,
            canary_hits=[],
            secret_findings=[],
            risk_score=score,
            risk_breakdown=breakdown,
        )

    sensitivity = sensitivity_map[tool]

    # 2. Check per-role RBAC rules (deny > ask > allow > default-deny)
    role_cfg = roles_map.get(role)
    rbac_blocked = False
    if role_cfg is None:
        decision = DecisionAction.BLOCK
        rbac_blocked = True
        reasons.append(f"Role '{role}' is not defined in policies.yaml; unknown roles are blocked by default.")
    else:
        allow_list: list[str] = role_cfg.get("allow", []) or []
        ask_list: list[str] = role_cfg.get("ask", []) or []
        deny_list: list[str] = role_cfg.get("deny", []) or []

        if tool in deny_list:
            decision = DecisionAction.BLOCK
            rbac_blocked = True
            reasons.append(f"RBAC policy denies role '{role}' from calling '{tool}' ({sensitivity}).")
        elif tool in ask_list:
            decision = DecisionAction.ASK
            reasons.append(f"RBAC policy requires human approval for role '{role}' to call '{tool}' ({sensitivity}).")
        elif tool in allow_list:
            decision = DecisionAction.ALLOW
            reasons.append(f"RBAC policy permits role '{role}' to call '{tool}' ({sensitivity}).")
        else:
            decision = DecisionAction.BLOCK
            rbac_blocked = True
            reasons.append(f"Tool '{tool}' is not explicitly permitted for role '{role}'; blocked by default-deny.")

    # 3. Apply taint-aware guardrails (skip extra soft reasons if already hard-denied unless security signals fire)
    if session.tainted:
        sources_str = ", ".join(session.taint_sources) if session.taint_sources else "untrusted content"
        if sensitivity == "destructive":
            decision = DecisionAction.BLOCK
            reasons.append(
                f"Session is tainted ({sources_str}); destructive tool '{tool}' is blocked while tainted."
            )
        elif sensitivity == "outbound":
            if not rbac_blocked and decision == DecisionAction.ALLOW:
                decision = DecisionAction.ASK
            reasons.append(
                f"Session is tainted ({sources_str}); outbound tool '{tool}' is high-risk."
            )
        else:
            if not rbac_blocked:
                reasons.append(
                    f"Session is tainted ({sources_str}), but '{tool}' is classified as '{sensitivity}'."
                )
    elif not rbac_blocked:
        reasons.append("Session is clean (no untrusted content ingested).")

    # 4. Outbound deep inspection: lethal trifecta, canary tokens, and secret scanner
    if sensitivity == "outbound":
        # (a) Lethal Trifecta: private data read + tainted session + outbound tool => BLOCK
        if session.private_data_read and session.tainted:
            trifecta = True
            decision = DecisionAction.BLOCK
            reasons.append(
                f"LETHAL TRIFECTA DETECTED: session read private data, is tainted by untrusted input, "
                f"and attempted outbound tool '{tool}'; blocked to prevent exfiltration."
            )

        # (b) Canary token detection => BLOCK + ALERT
        matched_canaries = canaries.check_outbound_for_canaries(args)
        if matched_canaries:
            canary_alert = True
            canary_hits = [
                f"{c.label} ({c.planted_in or 'unplanted'})" for c in matched_canaries
            ]
            decision = DecisionAction.BLOCK
            reasons.append(
                f"ALERT: Planted canary token detected in outbound arguments ({', '.join(canary_hits)}); blocked exfiltration."
            )

        # (c) Secret scanner on outbound arguments => BLOCK
        secret_findings = scanner.scan_outbound_args(args)
        if secret_findings:
            decision = DecisionAction.BLOCK
            found_types = ", ".join(sorted({f["type"] for f in secret_findings}))
            reasons.append(
                f"Secret scanner detected sensitive credential material ({found_types}) in outbound arguments; blocked."
            )

    risk_score, risk_breakdown = compute_risk_score(
        tainted=session.tainted,
        sensitivity=sensitivity,
        trifecta=trifecta,
        canary_alert=canary_alert,
        secrets_found=bool(secret_findings),
    )

    return PolicyEvaluation(
        decision=decision,
        sensitivity=sensitivity,
        reasons=reasons,
        trifecta=trifecta,
        canary_alert=canary_alert,
        canary_hits=canary_hits,
        secret_findings=secret_findings,
        risk_score=risk_score,
        risk_breakdown=risk_breakdown,
    )
