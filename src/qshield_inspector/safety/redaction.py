
"""Redact secret-like values so they never appear in reports or logs."""
import re

_SECRET_PATTERNS = [
    # Matches: api_key = "abc...", secret_key = "...", private_key = "...", password = "..."
    (re.compile(
        r"(?i)\b(secret[_-]?key|private[_-]?key|api[_-]?key|apikey|"
        r"encryption[_-]?key|signing[_-]?key|access[_-]?key|"
        r"password|passwd|pwd|secret|token)\s*[=:]\s*"
        r"['\"]?([A-Za-z0-9_\-]{6,})['\"]?"
    ), "SECRET"),

    (re.compile(r"(?i)bearer\s+[A-Za-z0-9_\-\.=]{10,}"), "BEARER_TOKEN"),
    (re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"), "PRIVATE_KEY_HEADER"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS_ACCESS_KEY"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "GITHUB_TOKEN"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "OPENAI_KEY"),
]


def redact(text: str) -> str:
    if not text:
        return text
    out = text
    for pattern, kind in _SECRET_PATTERNS:
        out = pattern.sub(lambda m: f"[REDACTED:{kind}]", out)
    return out


def contains_secret_like(text: str) -> bool:
    return any(p.search(text) for p, _ in _SECRET_PATTERNS)
