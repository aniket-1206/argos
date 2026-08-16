"""Assessment module interface + shared helpers.

Adding a new module = subclass Module, implement run(), register it.
This is the single extension point contributors touch (D3).
"""

from __future__ import annotations

import asyncio
import shutil
from abc import ABC, abstractmethod

from argos.core.creds import redact
from argos.core.models import ModuleResult
from argos.core.scope import Scope


class Module(ABC):
    name: str = "unnamed"
    #: external CLI binaries this module needs on PATH
    requires: list[str] = []

    def missing_tools(self) -> list[str]:
        return [t for t in self.requires if shutil.which(t) is None]

    @abstractmethod
    async def run(self, scope: Scope, target: str) -> ModuleResult:
        """Assess `target`. Caller has already verified it's in scope."""
        ...

    def skipped(self, detail: str) -> ModuleResult:
        return ModuleResult(module=self.name, status="skipped", detail=detail)

    def errored(self, detail: str) -> ModuleResult:
        return ModuleResult(module=self.name, status="error", detail=redact(detail))


async def run_cmd(
    *args: str, timeout: float = 120.0, input_text: str | None = None
) -> tuple[int, str, str]:
    """Run a subprocess, capture stdout/stderr, redact secrets from both.

    Never raises on non-zero exit — returns the code so the module decides.
    """
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE if input_text else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(
            proc.communicate(input_text.encode() if input_text else None),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        proc.kill()
        return 124, "", f"timeout after {timeout}s running {args[0]}"
    return (
        proc.returncode or 0,
        redact(out.decode(errors="replace")),
        redact(err.decode(errors="replace")),
    )
