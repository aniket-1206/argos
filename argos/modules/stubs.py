"""Later-phase modules (4-7), registered but not yet implemented.

They return status="skipped" with a clear "not implemented" detail so the
structure is visible and the report honestly shows what was NOT assessed,
rather than silently omitting whole categories. See PHASES.md.
"""

from __future__ import annotations

from argos.core.models import ModuleResult
from argos.core.scope import Scope
from argos.modules.base import Module


class _NotYet(Module):
    phase = "?"

    async def run(self, scope: Scope, target: str) -> ModuleResult:
        return self.skipped(f"not implemented yet (planned in PHASES.md {self.phase})")


class LoggingCoverageModule(_NotYet):
    name = "logging_coverage"
    phase = "Phase 4"


class BusinessLogicModule(_NotYet):
    name = "business_logic"
    phase = "Phase 5"


class WafRateLimitModule(_NotYet):
    name = "waf_rate_limit"
    phase = "Phase 5"


class PiiExposureModule(_NotYet):
    name = "pii_exposure"
    phase = "Phase 6"


class CicdModule(_NotYet):
    name = "cicd"
    phase = "Phase 7"
