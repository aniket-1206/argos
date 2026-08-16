"""Credential intake + redaction.

Credentials come from the environment / .env only. They live in-process,
are never persisted, and every value is registered with the redactor so
it can be scrubbed from any log line, tool output, or report artifact
before that text leaves the process.
"""

from __future__ import annotations

import os

from dotenv import load_dotenv

# Env var names Argos knows about. Anything matching these (or containing
# a secret-ish substring) gets registered for redaction automatically.
_KNOWN_KEYS = [
    "ARGOS_APP_USERNAME",
    "ARGOS_APP_PASSWORD",
    "ARGOS_APP_API_TOKEN",
    "ARGOS_CLOUD_READONLY_KEY",
    "ARGOS_LOGGING_API_KEY",
]

_SECRETY = ("PASSWORD", "TOKEN", "SECRET", "KEY", "CREDENTIAL")

_registered: set[str] = set()


def load_credentials() -> dict[str, str]:
    """Load .env into the environment and register secrets for redaction."""
    load_dotenv(override=False)
    creds: dict[str, str] = {}
    for name, value in os.environ.items():
        if not value:
            continue
        if name in _KNOWN_KEYS or any(s in name.upper() for s in _SECRETY):
            creds[name] = value
            register_secret(value)
    return creds


def register_secret(value: str) -> None:
    """Register a raw secret value so redact() will scrub it."""
    if value and len(value) >= 4:
        _registered.add(value)


def redact(text: str) -> str:
    """Replace every registered secret in `text` with a placeholder.

    Call this on ANYTHING that might contain a credential before it is
    logged, returned to the model, or written to a report.
    """
    if not text:
        return text
    out = text
    for secret in _registered:
        out = out.replace(secret, "«redacted»")
    return out
