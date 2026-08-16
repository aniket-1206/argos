"""Runner: executes modules against an in-scope target and assembles an
Assessment. Every module call is scope-gated here (D4) — a module can
never run against an out-of-scope target even if invoked directly."""

from __future__ import annotations

from datetime import datetime, timezone

from argos.core.models import Assessment
from argos.core.scope import Scope
from argos.modules.registry import ALL_MODULES, MODULES_BY_NAME


async def run_assessment(
    scope: Scope, target: str | None = None, only: list[str] | None = None
) -> Assessment:
    tgt = target or scope.target.domain
    scope.assert_in_scope(tgt)  # hard gate

    modules = (
        [MODULES_BY_NAME[n] for n in only if n in MODULES_BY_NAME]
        if only
        else ALL_MODULES
    )

    assessment = Assessment(target_domain=tgt)
    for mod in modules:
        try:
            res = await mod.run(scope, tgt)
        except Exception as e:  # noqa: BLE001 - never let one module kill the run
            res = mod.errored(f"unhandled error: {e}")
        assessment.results.append(res)
    assessment.finished_at = datetime.now(timezone.utc).isoformat()
    return assessment
