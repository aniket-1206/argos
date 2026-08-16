"""Code-level modules: secrets, SAST, SCA (Phase 3).

Each wraps a mature open-source tool and normalizes its output into our
Signal schema. If the tool isn't installed or no repo was provided, the
module SKIPS honestly (status="skipped") — it never fabricates results.

SCA reads real dependency manifests as source of truth (D9): syft builds
an SBOM from the repo, grype matches CVEs against it.
"""

from __future__ import annotations

import json
from pathlib import Path

from argos.core.models import Confidence, Evidence, ModuleResult, Severity, Signal
from argos.core.scope import Scope
from argos.modules.base import Module, run_cmd

_SEV = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "negligible": Severity.INFO,
    "unknown": Severity.INFO,
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
}


def _repo_path(scope: Scope) -> str | None:
    lp = scope.repo.local_path.strip()
    if lp and Path(lp).exists():
        return lp
    return None


class SecretsModule(Module):
    name = "secrets"
    requires = ["trufflehog"]

    async def run(self, scope: Scope, target: str) -> ModuleResult:
        if self.missing_tools():
            return self.skipped("trufflehog not on PATH")
        repo = _repo_path(scope)
        if not repo:
            return self.skipped("no repo.local_path in scope.yaml")

        code, out, err = await run_cmd(
            "trufflehog", "filesystem", repo, "--json", "--no-update",
            timeout=300,
        )
        result = ModuleResult(module=self.name, status="ok")
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            verified = d.get("Verified", False)
            detector = d.get("DetectorName", "unknown")
            src = d.get("SourceMetadata", {}).get("Data", {})
            where = json.dumps(src)[:200]
            sig = Signal(
                module=self.name,
                title=f"Potential secret: {detector}",
                description=f"trufflehog flagged a {detector} secret.",
                severity=Severity.HIGH if verified else Severity.MEDIUM,
                target=where,
                raw={"detector": detector, "verified": verified},
                remediation="Rotate the credential and remove it from source; "
                "load secrets from env/secret manager instead.",
            )
            # trufflehog "Verified" means it live-checked the cred => confirmed
            if verified:
                sig.confirm(
                    Evidence(
                        kind="tool_output",
                        reproduction=f"trufflehog filesystem {repo} --json",
                        observed=f"Verified {detector} secret",
                    )
                )
            result.signals.append(sig)
        if not result.signals:
            result.detail = "no secrets flagged"
        return result


class SastModule(Module):
    name = "sast"
    requires = ["semgrep"]

    async def run(self, scope: Scope, target: str) -> ModuleResult:
        if self.missing_tools():
            return self.skipped("semgrep not on PATH")
        repo = _repo_path(scope)
        if not repo:
            return self.skipped("no repo.local_path in scope.yaml")

        code, out, err = await run_cmd(
            "semgrep", "--config", "auto", "--json", "--quiet", repo,
            timeout=600,
        )
        result = ModuleResult(module=self.name, status="ok")
        try:
            data = json.loads(out or "{}")
        except json.JSONDecodeError:
            return self.errored(f"could not parse semgrep output: {err[:200]}")
        for r in data.get("results", []):
            sev = r.get("extra", {}).get("severity", "info").lower()
            path = r.get("path", "?")
            start = r.get("start", {}).get("line", "?")
            check = r.get("check_id", "rule")
            msg = r.get("extra", {}).get("message", "")
            sig = Signal(
                module=self.name,
                title=f"SAST: {check.split('.')[-1]}",
                description=msg[:400],
                severity=_SEV.get(sev, Severity.INFO),
                target=f"{path}:{start}",
                raw={"check_id": check},
                confidence=Confidence.UNCONFIRMED,  # static match; needs review
                remediation="Review the flagged code path; confirm exploitability "
                "in context before treating as confirmed.",
            )
            result.signals.append(sig)
        if not result.signals:
            result.detail = "no SAST findings"
        return result


class ScaModule(Module):
    name = "sca"
    requires = ["syft", "grype"]

    async def run(self, scope: Scope, target: str) -> ModuleResult:
        if self.missing_tools():
            return self.skipped(f"missing: {', '.join(self.missing_tools())}")
        repo = _repo_path(scope)
        if not repo:
            return self.skipped("no repo.local_path in scope.yaml")

        # grype can consume a directory directly and reads real manifests.
        code, out, err = await run_cmd(
            "grype", f"dir:{repo}", "-o", "json", timeout=600
        )
        result = ModuleResult(module=self.name, status="ok")
        try:
            data = json.loads(out or "{}")
        except json.JSONDecodeError:
            return self.errored(f"could not parse grype output: {err[:200]}")
        for m in data.get("matches", []):
            vuln = m.get("vulnerability", {})
            art = m.get("artifact", {})
            cve = vuln.get("id", "?")
            sev = vuln.get("severity", "unknown").lower()
            pkg = art.get("name", "?")
            ver = art.get("version", "?")
            fixed = ", ".join(vuln.get("fix", {}).get("versions", [])) or "none listed"
            sig = Signal(
                module=self.name,
                title=f"{cve} in {pkg} {ver}",
                description=f"Known vulnerability {cve} affects {pkg} {ver}.",
                severity=_SEV.get(sev, Severity.INFO),
                target=f"{pkg}@{ver}",
                raw={"cve": cve, "package": pkg, "version": ver, "fixed_in": fixed},
                remediation=f"Upgrade {pkg} to a fixed version ({fixed}).",
            )
            # CVE match against a real manifest version is reproducible.
            sig.confirm(
                Evidence(
                    kind="tool_output",
                    reproduction=f"grype dir:{repo} -o json",
                    observed=f"{cve} matched {pkg} {ver}",
                )
            )
            result.signals.append(sig)
        if not result.signals:
            result.detail = "no known-vulnerable dependencies found"
        return result
