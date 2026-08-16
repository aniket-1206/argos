# Argos — AI Security Assessment Harness

## PRD (Product Requirements Document)

### 1. What this is

Argos is an open-source **MCP server** that turns Claude (Opus recommended, any
MCP-capable model works) into a security assessor for a domain you own and
control. You point it at your domain, hand it the credentials you already
have (API tokens, admin logins, cloud creds — whatever's needed for
authenticated testing), and it runs a structured technical assessment,
validates findings against real evidence, and hands back a report.

It is **not** a blind internet-scanning pentest bot. It assumes you are the
owner/operator of the target and are authorizing the scan yourself.

### 2. Problem

- Full security assessments (recon, auth testing, SAST, SCA, secrets
  detection) require running 6-10 different tools, correlating their output
  by hand, and manually chasing down which findings are real vs. noise.
- Most people who could benefit from this (indie hackers, small teams,
  students, people self-hosting things) don't have budget for a pentest firm
  and don't have the time to learn every tool.
- Existing scanners produce raw, high-false-positive output. Nobody has time
  to triage 400 nuclei hits.

### 3. Goal

Give any person with a Claude subscription/API key and a domain they own a
single command that produces a **validated, evidence-backed security
report** — not a wall of raw tool output.

### 4. Non-goals (v1)

- Not a SIEM. No Kibana/Wazuh/log-pipeline integration.
- Not for scanning domains you don't own/control — the harness requires an
  explicit ownership attestation before it runs anything.
- Not a fully autonomous "hack everything" agent — every finding requires
  reproducible evidence before it's reported as confirmed.
- Not CI/CD-integrated in v1 (that's a later phase).

### 5. Users

- Indie developers / solo founders self-hosting apps
- Small eng/security teams without dedicated AppSec headcount
- Students and security learners who want a real harness, not a toy
- Anyone who clones the repo and runs `argos scan mydomain.com`

### 6. How it works (high level)

1. **Scope declaration** — user creates a `scope.yaml` declaring the target
   domain(s), in-scope subdomains/IP ranges, and explicitly attests
   ownership/authorization. Argos refuses to run without this file.
2. **Credential intake** — user supplies any credentials needed for
   authenticated testing (app login, API keys, cloud IAM read creds) via
   environment variables or a local `.env` (never committed, never logged,
   never sent anywhere except the target itself).
2.5. **Logging/monitoring source intake (optional)** — Argos asks the user
   whether they already run a logging/monitoring/SIEM stack (Wazuh, ELK/
   Kibana, Datadog, CloudWatch, Splunk, Grafana Loki, or anything else) and,
   if so, requests read credentials or an existing MCP connector for it.
   This is never required — if the user has nothing or declines, Argos
   proceeds without it. If provided, Argos uses it as a **read-only signal
   source**: it pulls existing alerts/logs relevant to discovered assets to
   (a) check whether findings would actually get noticed by current
   monitoring, and (b) enrich findings with real traffic evidence instead of
   just a point-in-time scan. Argos never writes to or configures the
   user's logging stack.
3. **MCP tool exposure** — Argos exposes each assessment module as an MCP
   tool (`argos.recon`, `argos.auth_check`, `argos.secrets_scan`,
   `argos.sast`, `argos.sca`, etc). Claude (Opus or any MCP client) calls
   these tools, reasons over the combined output, and drives the assessment
   conversationally.
4. **Evidence-gated findings** — a raw tool hit (e.g. a nuclei match) is
   never reported as a "finding" until it's been confirmed either by a
   second independent signal or a reproducible technical check (e.g. an
   actual unauthenticated request returning the sensitive data, not just a
   pattern match).
5. **Report** — Markdown + JSON output: executive summary, findings by
   severity, evidence for each, remediation guidance.

### 7. Assessment scope (v1 / MVP)

- **Recon & infra** — subdomain enumeration, port/service discovery, TLS
  config check, DNS hygiene (SPF/DKIM/DMARC, zone transfer, takeover risk).
  All **network-level detection is done through a real Chrome instance via
  the Chrome DevTools Protocol** (headless, driven by Argos), not just raw
  socket/CLI scanners. This means Argos sees what an actual browser sees:
  every request/response on the wire (including third-party scripts and
  trackers pulled in at runtime), mixed-content warnings, actual security
  headers as applied (CSP, HSTS, X-Frame-Options, etc.), console errors
  that leak internal info, and cert chain details as the browser evaluates
  them — not just what a CLI tool infers from a raw handshake. CLI scanners
  (naabu/nmap) are still used for raw port discovery outside what a browser
  session touches; CDP is the source of truth for anything web-facing.
- **Auth, session & access control** — login flow analysis, session token
  strength/expiry, IDOR/broken object-level access checks (authenticated,
  using user-supplied creds), missing auth on discovered endpoints
- **Secrets & hardcoded credentials** — repo scan (if a repo URL is given)
  and live-endpoint scan for exposed keys/tokens
- **SAST** — static code scan (if repo access given) via open-source
  engines (Semgrep as primary)
- **SCA / dependency & CVE check** — reads the target's actual dependency
  manifests (`requirements.txt`/`pyproject.toml` for Python, `package.json`
  /lockfiles for Node, `pom.xml`/`build.gradle` for Java, `go.mod`, etc.) as
  the source of truth for what's actually installed, then does known-CVE
  matching and outdated-package flagging against that real manifest data
  (via syft for SBOM generation + grype for CVE matching) — not a runtime
  guess. If no repo is given, this module is skipped and reported as
  "not assessed" rather than silently omitted.
- **Logging & monitoring coverage check (optional, pluggable)** — if the
  user connects an existing logging/SIEM/monitoring tool (via its MCP
  server if it has one, or a generic REST adapter if not), Argos checks
  whether discovered assets and findings actually have monitoring/alerting
  coverage, and pulls corroborating log evidence for findings. No specific
  vendor required or assumed.

### 8. Assessment scope (later phases — see PHASES.md)

- Business-logic / bypass / spam-abuse scenario testing
- PII exposure & excessive data disclosure review
- WAF coverage, rate-limiting, bot-protection testing
- CI/CD pipeline security review
- Server hardening / IT hygiene checklist automation
- Deeper first-class connectors for specific SIEM/monitoring vendors
  (beyond the generic pluggable adapter from v1)

### 9. Non-functional requirements

- **Safety-first**: hard-fail if no `scope.yaml` attestation exists.
  Refuses out-of-scope targets even if Claude is asked to "just check this
  other domain too."
- **No credential persistence**: creds live in-process only, redacted from
  every log line and every report artifact.
- **Model-agnostic**: any MCP-capable Claude model can drive it; the
  evidence-validation reasoning step is designed and tested against Opus
  for accuracy, but nothing is hardcoded to a specific model.
- **Reproducibility**: every confirmed finding in the report includes the
  exact request/command used to verify it, so a human can re-run it.
- **Extensibility**: adding a new assessment module = implementing one
  interface and registering it — this is the main lever for open-source
  contributions.
- **No hard vendor dependencies**: nothing in v1 requires a specific
  logging/monitoring/SIEM product. The connector interface is generic
  (MCP-first, generic REST fallback) so a contributor can add a new backend
  without touching core logic.

### 10. Success metrics

- A new user can go from `git clone` to first report in under 15 minutes
  (their own domain, own creds).
- False-positive rate on "confirmed" findings is near zero (unconfirmed
  raw hits are shown separately, clearly labeled as unvalidated).
- At least one full assessment module category ships and works end-to-end
  before adding the next.

### 11. License & distribution

- Open source, MIT or Apache-2.0 (see DECISIONS.md for the call).
- Distributed as a pip-installable MCP server + a GitHub repo with a
  README a stranger can follow with no prior context.
