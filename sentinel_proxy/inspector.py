"""HTTP header & body PII / Bearer token leak detector."""

from __future__ import annotations

import re

PII_PATTERNS = {
    "email": re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"),
    "bearer_token": re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
}


def inspect_http_payload(headers: dict[str, str], body: str) -> list[dict[str, str]]:
    """Inspect HTTP headers and body for unencrypted PII or leaked tokens."""
    findings: list[dict[str, str]] = []
    combined = "\n".join(f"{k}: {v}" for k, v in headers.items()) + "\n" + body
    for kind, pattern in PII_PATTERNS.items():
        if pattern.search(combined):
            findings.append({"type": kind, "severity": "HIGH"})
    return findings
