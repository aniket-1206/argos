"""Auth, session & access-control module (Phase 2).

Partially implemented. Session-cookie hygiene checks are real and run now.
The IDOR/BOLA and missing-auth checks are inherently app-specific: they
are scaffolded with a clear interface and honest "needs configuration"
skips rather than guessing endpoints, because a wrong guess here means
either false positives or hammering the app. The prompt layer instructs
the model to drive these with real endpoint knowledge.
"""

from __future__ import annotations

import httpx

from argos.core.models import Evidence, ModuleResult, Severity, Signal
from argos.core.scope import Scope
from argos.modules.base import Module


class AuthModule(Module):
    name = "auth"
    requires: list[str] = []

    async def run(self, scope: Scope, target: str) -> ModuleResult:
        result = ModuleResult(module=self.name, status="ok")
        url = target if target.startswith("http") else f"https://{target}"

        # --- session cookie hygiene (real, runs now) ---
        try:
            async with httpx.AsyncClient(
                follow_redirects=True, timeout=20
            ) as client:
                r = await client.get(url)
        except Exception as e:  # noqa: BLE001
            return self.errored(f"could not reach {url}: {e}")

        for cookie_header in r.headers.get_list("set-cookie") if hasattr(
            r.headers, "get_list"
        ) else [r.headers.get("set-cookie", "")]:
            if not cookie_header:
                continue
            low = cookie_header.lower()
            name = cookie_header.split("=")[0].strip()
            problems = []
            if "httponly" not in low:
                problems.append("missing HttpOnly")
            if "secure" not in low:
                problems.append("missing Secure")
            if "samesite" not in low:
                problems.append("missing SameSite")
            if problems:
                sig = Signal(
                    module=self.name,
                    title=f"Weak session cookie flags: {name}",
                    description=f"Cookie '{name}' is {', '.join(problems)}.",
                    severity=Severity.MEDIUM,
                    target=url,
                    remediation="Set HttpOnly, Secure, and SameSite on session "
                    "cookies.",
                )
                sig.confirm(
                    Evidence(
                        kind="http_request",
                        reproduction=f"curl -sI {url} | grep -i set-cookie",
                        observed=cookie_header[:200],
                    )
                )
                result.signals.append(sig)

        # --- IDOR / missing-auth: scaffolded, needs app-specific endpoints ---
        result.signals.append(
            Signal(
                module=self.name,
                title="Access-control testing not auto-run",
                description=(
                    "IDOR/BOLA and missing-auth checks require known "
                    "endpoints and two credential sets. Provide them so the "
                    "model can drive authenticated vs unauthenticated "
                    "comparisons. Not assessed automatically to avoid false "
                    "positives."
                ),
                severity=Severity.INFO,
                target=url,
                remediation="Supply endpoint list + a second low-priv account "
                "for access-control testing.",
            )
        )
        if not [s for s in result.signals if s.severity.rank > 0]:
            result.detail = "session hygiene ok; access-control needs config"
        return result
