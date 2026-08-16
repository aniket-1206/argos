"""Central module registry. Register a new Module here to make it
available to the runner and MCP server."""

from __future__ import annotations

from argos.modules.auth import AuthModule
from argos.modules.base import Module
from argos.modules.code import ScaModule, SastModule, SecretsModule
from argos.modules.recon import ReconModule
from argos.modules.stubs import (
    BusinessLogicModule,
    CicdModule,
    LoggingCoverageModule,
    PiiExposureModule,
    WafRateLimitModule,
)

# Order matters: recon first (it profiles the target for everything else).
ALL_MODULES: list[Module] = [
    ReconModule(),
    AuthModule(),
    SecretsModule(),
    SastModule(),
    ScaModule(),
    LoggingCoverageModule(),
    BusinessLogicModule(),
    WafRateLimitModule(),
    PiiExposureModule(),
    CicdModule(),
]

MODULES_BY_NAME: dict[str, Module] = {m.name: m for m in ALL_MODULES}
