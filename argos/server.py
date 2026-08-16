"""Argos MCP server.

Exposes the assessment as MCP tools any Claude client can drive:
  - argos_scope_status : report scope + which tools/creds are available
  - argos_run_module   : run a single module (recon, auth, secrets, ...)
  - argos_full_assessment : run everything in scope, return the report
  - argos_system_prompt : return the operator prompt + per-target context

The server never bypasses the scope gate: every scanning path goes through
runner.run_assessment / scope.assert_in_scope.

Run:  python -m argos.server   (stdio transport)
"""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from argos.core.creds import load_credentials, redact
from argos.core.runner import run_assessment
from argos.core.scope import ScopeError, load_scope
from argos.modules.registry import MODULES_BY_NAME
from argos.prompts.profile import TargetProfile
from argos.prompts.system import SYSTEM_PROMPT, build_context_prompt
from argos.report.render import to_json, to_markdown

mcp = FastMCP("argos")


def _load():
    """Load scope + creds, surfacing scope errors as readable strings."""
    scope = load_scope()
    creds = load_credentials()
    return scope, creds


@mcp.tool()
async def argos_scope_status() -> str:
    """Report the current scope, authorization status, and which external
    tools / credentials are available. Call this first."""
    try:
        scope, creds = _load()
    except ScopeError as e:
        return f"SCOPE NOT READY: {e}"

    tool_status = {}
    for name, mod in MODULES_BY_NAME.items():
        missing = mod.missing_tools()
        tool_status[name] = "ready" if not missing else f"missing: {missing}"

    return redact(json.dumps({
        "authorized": True,
        "domain": scope.target.domain,
        "in_scope_subdomains": scope.target.in_scope_subdomains,
        "repo_configured": bool(scope.repo.local_path or scope.repo.url),
        "logging_tool": scope.logging_monitoring.tool or "none",
        "credentials_loaded": sorted(creds.keys()),
        "modules": tool_status,
    }, indent=2))


@mcp.tool()
async def argos_system_prompt(target: str = "") -> str:
    """Return the Argos operator system prompt. Load this into your own
    reasoning context before assessing. Pass a target to get profile-aware
    context (call after argos_run_module recon so a profile exists)."""
    prompt = SYSTEM_PROMPT
    return prompt


@mcp.tool()
async def argos_run_module(module: str, target: str = "") -> str:
    """Run a single assessment module against an in-scope target.
    module: one of the registered module names (recon, auth, secrets,
    sast, sca, ...). Returns the module's signals as JSON."""
    try:
        scope, _ = _load()
    except ScopeError as e:
        return f"SCOPE NOT READY: {e}"
    if module not in MODULES_BY_NAME:
        return f"unknown module {module!r}. Available: {sorted(MODULES_BY_NAME)}"
    tgt = target or scope.target.domain
    try:
        scope.assert_in_scope(tgt)
    except ScopeError as e:
        return f"REFUSED: {e}"

    assessment = await run_assessment(scope, tgt, only=[module])
    res = assessment.results[0]

    # If this was recon, surface the profile-aware context prompt too.
    context = ""
    if module == "recon":
        prof_raw = next(
            (s.raw for s in res.signals if s.title == "Target profile"), None
        )
        if prof_raw:
            profile = TargetProfile.model_validate(prof_raw)
            context = build_context_prompt(profile, tgt)

    return redact(json.dumps({
        "module": res.module,
        "status": res.status,
        "detail": res.detail,
        "confirmed": [s.model_dump() for s in res.confirmed],
        "unconfirmed": [s.model_dump() for s in res.unconfirmed],
        "context_prompt": context,
    }, indent=2, default=str))


@mcp.tool()
async def argos_full_assessment(target: str = "") -> str:
    """Run every in-scope module and return a full Markdown report plus a
    JSON summary. Use argos_run_module for iterative, reasoned assessment;
    use this for a one-shot complete run."""
    try:
        scope, _ = _load()
    except ScopeError as e:
        return f"SCOPE NOT READY: {e}"
    tgt = target or scope.target.domain
    try:
        scope.assert_in_scope(tgt)
    except ScopeError as e:
        return f"REFUSED: {e}"

    assessment = await run_assessment(scope, tgt)
    return to_markdown(assessment)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
