"""Scope + authorization gate (D4).

Nothing in Argos runs a scan until load_scope() succeeds. This is a
code-level gate, not a README warning. A prompt telling Claude to "also
check some-other-domain.com" cannot bypass it, because every module
calls scope.is_in_scope() on the target before touching the network.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from pathlib import Path

import yaml
from pydantic import BaseModel


class ScopeError(RuntimeError):
    """Raised when scope is missing, malformed, or unauthorized."""


class Authorization(BaseModel):
    i_own_or_am_authorized_to_test_this_target: bool = False
    attested_by: str = ""
    date: str = ""


class Target(BaseModel):
    domain: str
    in_scope_subdomains: list[str] = []
    in_scope_ip_ranges: list[str] = []
    excluded: list[str] = []


class RepoRef(BaseModel):
    url: str = ""
    local_path: str = ""


class LoggingRef(BaseModel):
    tool: str = ""
    mcp_connector: str = ""
    api_base_url: str = ""


class Scope(BaseModel):
    target: Target
    authorization: Authorization
    repo: RepoRef = RepoRef()
    logging_monitoring: LoggingRef = LoggingRef()

    def _hosts(self) -> list[str]:
        hosts = [self.target.domain, *self.target.in_scope_subdomains]
        return [h.lower().strip() for h in hosts if h.strip()]

    def is_in_scope(self, target: str) -> bool:
        """True only if `target` is explicitly authorized and not excluded."""
        t = target.lower().strip()
        # strip scheme/path if a URL was passed
        for prefix in ("https://", "http://"):
            if t.startswith(prefix):
                t = t[len(prefix):]
        t = t.split("/")[0].split(":")[0]

        for ex in self.target.excluded:
            if fnmatch.fnmatch(t, ex.lower().strip()):
                return False

        # IP range check
        try:
            ip = ipaddress.ip_address(t)
            for rng in self.target.in_scope_ip_ranges:
                if ip in ipaddress.ip_network(rng, strict=False):
                    return True
        except ValueError:
            pass  # not an IP, fall through to host matching

        for host in self._hosts():
            if t == host or fnmatch.fnmatch(t, host):
                return True
        return False

    def assert_in_scope(self, target: str) -> None:
        if not self.is_in_scope(target):
            raise ScopeError(
                f"Target {target!r} is NOT in the authorized scope. Argos "
                f"refuses to scan it. Add it to scope.yaml only if you own "
                f"or are authorized to test it."
            )


def load_scope(path: str | Path = "scope.yaml") -> Scope:
    """Load and validate scope.yaml. Raises ScopeError on any problem."""
    p = Path(path)
    if not p.exists():
        raise ScopeError(
            f"No scope file at {p}. Copy config/scope.yaml.example to "
            f"scope.yaml, declare your domain, and set "
            f"authorization.i_own_or_am_authorized_to_test_this_target: true"
        )
    try:
        data = yaml.safe_load(p.read_text()) or {}
        scope = Scope.model_validate(data)
    except Exception as e:  # noqa: BLE001
        raise ScopeError(f"scope.yaml is malformed: {e}") from e

    if not scope.authorization.i_own_or_am_authorized_to_test_this_target:
        raise ScopeError(
            "Authorization not granted. Set "
            "authorization.i_own_or_am_authorized_to_test_this_target: true "
            "in scope.yaml (you are attesting you own/control the target)."
        )
    if not scope.target.domain.strip():
        raise ScopeError("scope.yaml has no target.domain.")
    return scope
