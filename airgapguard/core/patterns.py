"""High-precision regex pattern catalog for credentials, private keys, database URIs, and PII."""
from __future__ import annotations

import re
from typing import Dict, Pattern

SECRET_PATTERNS: Dict[str, Dict[str, Any]] = {
    "AWS_ACCESS_KEY": {
        "category": "CREDENTIAL",
        "pattern": re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"),
    },
    "OPENAI_KEY": {
        "category": "CREDENTIAL",
        "pattern": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b"),
    },
    "GITHUB_TOKEN": {
        "category": "CREDENTIAL",
        "pattern": re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,255}\b"),
    },
    "JWT_TOKEN": {
        "category": "CREDENTIAL",
        "pattern": re.compile(r"\bey[A-Za-z0-9_\-]{10,}\.ey[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    },
    "STRIPE_KEY": {
        "category": "CREDENTIAL",
        "pattern": re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}\b"),
    },
    "SLACK_TOKEN": {
        "category": "CREDENTIAL",
        "pattern": re.compile(r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,32}\b"),
    },
    "PRIVATE_KEY": {
        "category": "KEY",
        "pattern": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    },
    "DATABASE_URI": {
        "category": "DATABASE_URI",
        "pattern": re.compile(r"(?:postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|rediss):\/\/[^:\s]+:[^@\s]+@[^\s\/]+(?:\/[^\s\?]*)?"),
    },
    "PII_EMAIL": {
        "category": "PII",
        "pattern": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b"),
    },
    "BEARER_AUTH": {
        "category": "CREDENTIAL",
        "pattern": re.compile(r"(?i)\bbearer\s+([A-Za-z0-9\-_\.\+=]{20,})\b"),
    },
}
