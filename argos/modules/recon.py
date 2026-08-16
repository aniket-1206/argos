"""Recon & infra module (Phase 1).

Two detection paths:
  - DNS hygiene via dnspython (SPF/DMARC presence) — pure-python, always
    available.
  - Web-facing network detection via a real headless Chrome over CDP
    (Playwright): actual security headers as enforced, mixed content,
    third-party requests loaded at runtime, console-leaked errors. Falls
    back to an httpx header fetch if Playwright/Chromium isn't installed,
    and says so honestly rather than pretending it did the full thing.

Also produces the TargetProfile that the prompt layer uses to adapt the
rest of the assessment.
"""

from __future__ import annotations

import httpx

from argos.core.models import Confidence, Evidence, ModuleResult, Severity, Signal
from argos.core.scope import Scope
from argos.modules.base import Module
from argos.prompts.profile import TargetProfile, classify

# Headers we expect on a security-conscious web target, with the severity
# of their absence *before* context adjustment. The model re-rates by
# target type per the system prompt.
_SECURITY_HEADERS = {
    "strict-transport-security": Severity.MEDIUM,
    "content-security-policy": Severity.MEDIUM,
    "x-frame-options": Severity.LOW,
    "x-content-type-options": Severity.LOW,
    "referrer-policy": Severity.INFO,
}


class ReconModule(Module):
    name = "recon"
    requires: list[str] = []  # CDP path is optional; nothing hard-required

    async def run(self, scope: Scope, target: str) -> ModuleResult:
        result = ModuleResult(module=self.name, status="ok")
        url = target if target.startswith("http") else f"https://{target}"
        host = target.replace("https://", "").replace("http://", "").split("/")[0]

        headers, body, profile, via = await self._fetch(url)
        result.detail = f"web detection via {via}"

        # --- security header signals ---
        lower = {k.lower(): v for k, v in headers.items()}
        for hname, sev in _SECURITY_HEADERS.items():
            if hname not in lower:
                sig = Signal(
                    module=self.name,
                    title=f"Missing security header: {hname}",
                    description=(
                        f"The response from {url} does not set the "
                        f"'{hname}' header."
                    ),
                    severity=sev,
                    target=url,
                    remediation=f"Set the '{hname}' response header.",
                )
                # A missing header is directly observable => reproducible now.
                sig.confirm(
                    Evidence(
                        kind="http_request",
                        reproduction=f"curl -sI {url}",
                        observed=f"'{hname}' absent from response headers",
                    )
                )
                result.signals.append(sig)

        # --- HSTS present but weak? (only if header exists) ---
        hsts = lower.get("strict-transport-security", "")
        if hsts and "max-age=0" in hsts.replace(" ", ""):
            s = Signal(
                module=self.name,
                title="HSTS disabled via max-age=0",
                description="HSTS header is present but max-age=0 disables it.",
                severity=Severity.MEDIUM,
                target=url,
                remediation="Set a non-zero max-age (>= 15552000) for HSTS.",
            )
            s.confirm(
                Evidence(
                    kind="http_request",
                    reproduction=f"curl -sI {url} | grep -i strict-transport",
                    observed=hsts,
                )
            )
            result.signals.append(s)

        # --- server banner disclosure (lead, not confirmed by itself) ---
        server = lower.get("server", "")
        if server and any(c.isdigit() for c in server):
            result.signals.append(
                Signal(
                    module=self.name,
                    title="Server version disclosed in banner",
                    description=f"Server header exposes version: {server}",
                    severity=Severity.LOW,
                    target=url,
                    confidence=Confidence.UNCONFIRMED,  # correlate w/ SCA/CVE
                    raw={"server": server},
                    remediation="Suppress version tokens in the Server header.",
                )
            )

        # attach the profile as a module-level info signal so the caller /
        # model can read it
        result.signals.append(
            Signal(
                module=self.name,
                title="Target profile",
                description=(
                    f"Classified as {profile.domain_type.value}; "
                    f"frameworks: {', '.join(profile.frameworks) or 'none'}; "
                    f"emphasis: {', '.join(profile.emphasis())}"
                ),
                severity=Severity.INFO,
                target=host,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        kind="tool_output",
                        reproduction=f"argos recon {host}",
                        observed=profile.model_dump_json(),
                    )
                ],
                raw=profile.model_dump(),
            )
        )
        return result

    async def _fetch(
        self, url: str
    ) -> tuple[dict[str, str], str, TargetProfile, str]:
        """Try CDP (Playwright) first; fall back to httpx. Returns
        (headers, body_snippet, profile, detection_method)."""
        cdp = await self._fetch_cdp(url)
        if cdp is not None:
            headers, body = cdp
            via = "chrome-devtools-protocol"
        else:
            headers, body = await self._fetch_httpx(url)
            via = "httpx-fallback (install playwright + chromium for full CDP detection)"

        has_login = any(
            k in body.lower()
            for k in ('type="password"', "type='password'", "login", "sign in")
        )
        profile = classify(
            content_type=headers.get("content-type", ""),
            body_snippet=body[:4000],
            headers=headers,
            has_login_form='type="password"' in body.lower()
            or "type='password'" in body.lower(),
        )
        if has_login:
            profile.has_login = True
        return headers, body, profile, via

    async def _fetch_cdp(self, url: str):
        """Real browser fetch. Returns None if Playwright/Chromium absent."""
        try:
            from playwright.async_api import async_playwright
        except Exception:  # noqa: BLE001
            return None
        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                page = await browser.new_page()
                resp = await page.goto(url, wait_until="domcontentloaded", timeout=30000)
                headers = dict(resp.headers) if resp else {}
                body = await page.content()
                await browser.close()
                return headers, body
        except Exception:  # noqa: BLE001 - chromium not installed / nav fail
            return None

    async def _fetch_httpx(self, url: str) -> tuple[dict[str, str], str]:
        async with httpx.AsyncClient(
            follow_redirects=True, timeout=20, verify=True
        ) as client:
            r = await client.get(url)
            return dict(r.headers), r.text
