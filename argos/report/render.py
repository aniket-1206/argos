"""Report rendering. Confirmed findings and unverified leads are rendered
in clearly separate sections — never mixed (D6). All output passes through
credential redaction."""

from __future__ import annotations

from argos.core.creds import redact
from argos.core.models import Assessment, Severity, Signal

_SEV_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]
_EMOJI = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "⚪",
}


def _finding_md(s: Signal) -> str:
    lines = [f"#### {_EMOJI[s.severity]} {s.title}  _(={s.severity.value})_"]
    lines.append(f"- **Target:** `{s.target}`")
    lines.append(f"- **Detail:** {s.description}")
    if s.remediation:
        lines.append(f"- **Fix:** {s.remediation}")
    for i, ev in enumerate(s.evidence, 1):
        lines.append(f"- **Evidence {i} ({ev.kind}):**")
        lines.append(f"  - reproduce: `{ev.reproduction}`")
        lines.append(f"  - observed: {ev.observed}")
    return "\n".join(lines)


def to_markdown(a: Assessment) -> str:
    confirmed = a.all_confirmed()
    leads = a.all_unconfirmed()

    out: list[str] = []
    out.append(f"# Argos Security Assessment — {a.target_domain}")
    out.append(f"_Started {a.started_at}_  \n_Finished {a.finished_at or 'n/a'}_\n")

    # summary counts
    counts = {sev: 0 for sev in _SEV_ORDER}
    for s in confirmed:
        counts[s.severity] += 1
    summary = "  ".join(
        f"{_EMOJI[sev]} {counts[sev]} {sev.value}" for sev in _SEV_ORDER
    )
    out.append("## Summary")
    out.append(f"**Confirmed findings:** {len(confirmed)}  ({summary})")
    out.append(f"**Unverified leads:** {len(leads)}\n")

    # module status table
    out.append("## Module coverage")
    out.append("| Module | Status | Detail |")
    out.append("|---|---|---|")
    for r in a.results:
        out.append(f"| {r.module} | {r.status} | {redact(r.detail)} |")
    out.append("")

    out.append("## Confirmed findings")
    if not confirmed:
        out.append("_None confirmed._\n")
    else:
        for sev in _SEV_ORDER:
            group = [s for s in confirmed if s.severity == sev]
            for s in group:
                out.append(_finding_md(s))
                out.append("")

    out.append("## Unverified leads (need manual/AI validation)")
    if not leads:
        out.append("_None._\n")
    else:
        out.append(
            "_These are raw signals not yet backed by reproducible evidence. "
            "Do not treat as confirmed._\n"
        )
        for s in leads:
            out.append(f"- {_EMOJI[s.severity]} **{s.title}** — `{s.target}` — "
                       f"{s.description}")
    return redact("\n".join(out))


def to_json(a: Assessment) -> str:
    return redact(a.model_dump_json(indent=2))
