"""Thin CLI for running Argos without an MCP client.

  argos scan               # full assessment on scope.yaml domain
  argos scan --module recon
  argos status             # scope + tool availability
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from argos.core.creds import load_credentials
from argos.core.runner import run_assessment
from argos.core.scope import ScopeError, load_scope
from argos.report.render import to_json, to_markdown


async def _scan(module: str | None, out: str | None) -> int:
    try:
        scope = load_scope()
    except ScopeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    load_credentials()
    only = [module] if module else None
    assessment = await run_assessment(scope, only=only)
    md = to_markdown(assessment)
    print(md)
    if out:
        Path(out).write_text(md)
        Path(out).with_suffix(".json").write_text(to_json(assessment))
        print(f"\n[written to {out} and {Path(out).with_suffix('.json')}]",
              file=sys.stderr)
    return 0


def main() -> None:
    p = argparse.ArgumentParser(prog="argos")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="run an assessment")
    s.add_argument("--module", help="run only this module")
    s.add_argument("--out", help="write report to this path (also .json)")
    sub.add_parser("status", help="show scope + tool availability")
    args = p.parse_args()

    if args.cmd == "scan":
        raise SystemExit(asyncio.run(_scan(args.module, args.out)))
    elif args.cmd == "status":
        try:
            scope = load_scope()
        except ScopeError as e:
            print(f"error: {e}", file=sys.stderr)
            raise SystemExit(2)
        from argos.modules.registry import MODULES_BY_NAME
        print(f"authorized: {scope.target.domain}")
        for name, mod in MODULES_BY_NAME.items():
            missing = mod.missing_tools()
            print(f"  {name:18} {'ready' if not missing else 'missing: ' + str(missing)}")


if __name__ == "__main__":
    main()
