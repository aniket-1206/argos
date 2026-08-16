# Argos

**Status: early / v0.1.** Phases 0-3 (recon, auth session checks, secrets,
SAST, SCA) work end-to-end. Phases 4-7 (logging connectors, business
logic, PII, CI/CD) are scaffolded but not implemented yet — see
[`PHASES.md`](./PHASES.md).

**An MCP security assessment harness.** Point Claude at a domain you own,
give it the credentials you already have, and get back a validated,
evidence-backed security report — not a wall of raw scanner output.

> ⚠️ **Authorized use only.** Argos will refuse to run without a
> `scope.yaml` explicitly attesting you own/control the target. This is not
> a tool for scanning domains that aren't yours.

## What it does

Argos runs as an MCP server. Any MCP-capable Claude client (Claude Code,
Claude Desktop, or your own Claude API integration) can call its tools to:

- Enumerate and assess recon/infra exposure (subdomains, ports, TLS, DNS)
- Test auth, session handling, and access control using credentials you
  provide
- Scan for hardcoded secrets, in code and on live endpoints
- Run SAST (Semgrep) and SCA/SBOM (syft + grype, CVE matching) against your
  codebase
- Optionally correlate findings against a logging/monitoring stack you
  already run (any tool — MCP connector if it has one, generic API
  otherwise; nothing required)

Every finding in the final report comes with the reproduction steps used to
confirm it. Raw, unconfirmed tool hits are shown separately, clearly
labeled — never mixed in as if they were verified.

See [`PRD.md`](./PRD.md) for the full product spec,
[`DECISIONS.md`](./DECISIONS.md) for why it's built this way, and
[`PHASES.md`](./PHASES.md) for the roadmap and what's actually shipped so
far.

## Requirements

- Python 3.11+
- Claude access via MCP (Claude Code, Claude Desktop, or the Claude API) —
  Opus recommended for the finding-validation reasoning step, but any
  MCP-capable model works
- Chrome/Chromium available for Playwright (headless) — used to drive real
  network-level detection over the Chrome DevTools Protocol (headers,
  mixed content, third-party requests, console leaks — see
  [`DECISIONS.md`](./DECISIONS.md) D8). Install via `playwright install
  chromium` after `pip install -r requirements.txt`.
- External scanner binaries on `PATH`:
  - [`subfinder`](https://github.com/projectdiscovery/subfinder) /
    [`amass`](https://github.com/owasp-amass/amass) — subdomain enum
  - [`naabu`](https://github.com/projectdiscovery/naabu) — port discovery
  - [`nuclei`](https://github.com/projectdiscovery/nuclei) — templated checks
  - [`testssl.sh`](https://testssl.sh/) — TLS/cert config
  - [`semgrep`](https://semgrep.dev/) — SAST
  - [`syft`](https://github.com/anchore/syft) +
    [`grype`](https://github.com/anchore/grype) — SBOM + CVE matching
  - [`trufflehog`](https://github.com/trufflesecurity/trufflehog) — secrets

## Quickstart

```bash
git clone https://github.com/aniket-1206/argos.git
cd argos
pip install -r requirements.txt
playwright install chromium

cp config/scope.yaml.example scope.yaml
# edit scope.yaml: declare your domain(s) and confirm ownership

cp .env.example .env
# edit .env: add credentials for anything you want authenticated-tested
# (app login, API tokens, cloud read creds). Never committed, never logged.

python -m argos.server   # starts the MCP server
```

Then point your MCP client at it. For Claude Code, add it to your MCP
config; for Claude Desktop, add it under the MCP servers section of
settings. Once connected, just talk to Claude:

> "Run a full assessment against the domain in scope.yaml."

## Credentials & privacy

- Credentials live in `.env`, loaded into memory only. Never written to
  logs, reports, or anywhere outside the process.
- `scope.yaml` and `.env` are both gitignored by default — don't commit
  them.
- Logging/monitoring connectors (if you choose to use one) are read-only —
  Argos never writes to or reconfigures your stack.

## Project status

Early-stage, building in public per [`PHASES.md`](./PHASES.md). Phase 0-3
(scaffolding + recon + auth/access + secrets/SAST/SCA) is the v1 milestone.

## Contributing

Not documented yet — `CONTRIBUTING.md` lands in Phase 8. Until then, open
an issue before sending a large PR.

## License

Apache-2.0. See [`LICENSE`](./LICENSE).
