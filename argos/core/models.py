"""Core data models for Argos.

Everything a module produces is a Signal. A Signal only becomes a
confirmed Finding once it carries reproducible Evidence (see D6). The
report renderer treats confirmed Findings and unconfirmed Signals
completely differently — this separation is the whole point of the tool.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class Confidence(str, Enum):
    # A raw tool hit nobody has corroborated yet.
    UNCONFIRMED = "unconfirmed"
    # Two independent signals agree, OR a live reproducible check passed.
    CONFIRMED = "confirmed"


class Evidence(BaseModel):
    """Reproducible proof a finding is real.

    `reproduction` must be something a human can literally re-run: an
    HTTP request, a shell command, a CDP action sequence. If you can't
    write one, the signal stays UNCONFIRMED.
    """

    kind: str  # "http_request" | "shell_command" | "cdp_capture" | "tool_output"
    reproduction: str  # the exact command/request to re-run
    observed: str  # what came back that proves the point
    captured_at: str = Field(default_factory=_now)


class Signal(BaseModel):
    """Something a module noticed. Not yet a finding."""

    module: str
    title: str
    description: str
    severity: Severity = Severity.INFO
    target: str  # host/url/endpoint/file this concerns
    raw: dict[str, Any] = Field(default_factory=dict)  # original tool output
    confidence: Confidence = Confidence.UNCONFIRMED
    evidence: list[Evidence] = Field(default_factory=list)
    remediation: str | None = None

    def confirm(self, *evidence: Evidence) -> "Signal":
        """Promote to CONFIRMED with reproducible evidence."""
        if not evidence:
            raise ValueError("cannot confirm a signal without evidence")
        self.evidence.extend(evidence)
        self.confidence = Confidence.CONFIRMED
        return self


class ModuleResult(BaseModel):
    """What one assessment module returns."""

    module: str
    status: str  # "ok" | "skipped" | "error"
    detail: str = ""  # why skipped/errored, human-readable
    signals: list[Signal] = Field(default_factory=list)

    @property
    def confirmed(self) -> list[Signal]:
        return [s for s in self.signals if s.confidence == Confidence.CONFIRMED]

    @property
    def unconfirmed(self) -> list[Signal]:
        return [s for s in self.signals if s.confidence == Confidence.UNCONFIRMED]


class Assessment(BaseModel):
    """The full run: every module's result, ready to render."""

    target_domain: str
    started_at: str = Field(default_factory=_now)
    finished_at: str | None = None
    results: list[ModuleResult] = Field(default_factory=list)

    def all_confirmed(self) -> list[Signal]:
        out: list[Signal] = []
        for r in self.results:
            out.extend(r.confirmed)
        return sorted(out, key=lambda s: s.severity.rank, reverse=True)

    def all_unconfirmed(self) -> list[Signal]:
        out: list[Signal] = []
        for r in self.results:
            out.extend(r.unconfirmed)
        return sorted(out, key=lambda s: s.severity.rank, reverse=True)
