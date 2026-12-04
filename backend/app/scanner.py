"""Secret scanner for outbound tool arguments in AegisGate."""

import math
import re
from typing import Any

# Regex rules for common credentials and .env secret patterns
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    (
        "env_secret_assignment",
        re.compile(
            r"(?im)\b[A-Z0-9_]*(?:SECRET|API_KEY|ACCESS_KEY|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|DB_URL)[A-Z0-9_]*\s*=\s*[^\s'\"]{6,}"
        ),
    ),
    ("provider_token_prefix", re.compile(r"\b(?:sk_live_|sk_test_|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,})\b")),
    ("connection_string_creds", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]+@[^\s]+")),
]

TOKEN_SPLIT_RE = re.compile(r"[\s,;\"'<>()\[\]{}]+")


def _shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _mask_secret(value: str) -> str:
    """Mask sensitive matches so audit logs do not store raw credentials."""
    clean = value.strip()
    if len(clean) <= 10:
        return "***"
    return f"{clean[:4]}...{clean[-4:]}"


def flatten_arg_strings(value: Any) -> list[str]:
    """Recursively extract all string representations from tool arguments."""
    results: list[str] = []
    if isinstance(value, str):
        results.append(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            results.append(str(k))
            results.extend(flatten_arg_strings(v))
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            results.extend(flatten_arg_strings(item))
    elif value is not None:
        results.append(str(value))
    return results


def _is_high_entropy_candidate(token: str) -> bool:
    """Check whether a token looks like a random high-entropy secret string."""
    if len(token) < 20:
        return False
    # Ignore URLs and standard filesystem paths to reduce false positives
    if token.startswith(("http://", "https://", "/", "./", "../")):
        return False
    has_alpha = any(c.isalpha() for c in token)
    has_digit_or_sym = any(c.isdigit() or c in "_-+=/$!" for c in token)
    if not (has_alpha and has_digit_or_sym):
        return False
    return _shannon_entropy(token) >= 3.8


def scan_outbound_args(args: dict[str, Any]) -> list[dict[str, str]]:
    """Scan outbound tool arguments for credentials, keys, and high-entropy secrets."""
    findings: list[dict[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()

    texts = flatten_arg_strings(args)
    for text in texts:
        for secret_type, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                masked = _mask_secret(match.group(0))
                key = (secret_type, masked)
                if key not in seen_pairs:
                    seen_pairs.add(key)
                    findings.append({"type": secret_type, "match": masked})

        # Scan individual tokens for high-entropy strings not already captured
        for token in TOKEN_SPLIT_RE.split(text):
            # If token is key=value, inspect the value part
            candidate = token.split("=", 1)[1] if "=" in token else token
            if _is_high_entropy_candidate(candidate):
                masked = _mask_secret(candidate)
                key = ("high_entropy_string", masked)
                if key not in seen_pairs and not any(f["match"] == masked for f in findings):
                    seen_pairs.add(key)
                    findings.append({"type": "high_entropy_string", "match": masked})

    return findings
