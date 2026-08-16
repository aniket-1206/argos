# PHASES.md — Argos Roadmap

Each phase must have a working end-to-end demo before the next one starts.
No phase begins with an unfinished previous phase.

---

## Phase 0 — Scaffolding & safety gate
**Goal**: The skeleton that every later phase depends on.

- Repo structure, `pyproject.toml`/`requirements.txt`, CI lint/test skeleton
- MCP server boilerplate (tool registration, stdio/http transport)
- `scope.yaml` schema + the hard authorization gate (D4) — this must exist
  and be enforced before any real module ships
- Credential intake: `.env` loading, in-memory-only handling, redaction
  in all logging output
- Report data model (findings, evidence, severity) + Markdown/JSON renderer
  with no modules feeding it yet (renders an empty/example report)

**Exit criteria**: `argos scan --scope scope.yaml` runs, refuses without a
valid scope file, and produces an empty-but-correctly-formatted report.

---

## Phase 1 — Recon & infra module
**Goal**: First real assessment capability.

- Subdomain enumeration (subfinder/amass wrapper)
- Port/service discovery (naabu/nmap wrapper, for raw ports outside the
  browser's reach)
- **CDP-driven web-facing detection** (D8): headless Chrome session per
  discovered host — captures actual request/response traffic, security
  headers as enforced, mixed-content warnings, third-party scripts loaded
  at runtime, console-leaked errors, and cert chain as the browser
  evaluates it
- TLS/cert config check (testssl.sh wrapper, cross-checked against the CDP
  cert view)
- DNS hygiene: SPF/DKIM/DMARC presence, zone transfer check,
  subdomain-takeover risk check
- Evidence-gated finding logic (D6) implemented for this module first,
  as the template other modules will follow

**Exit criteria**: Running against a real owned test domain produces a
report with correctly-validated recon findings and reproduction steps.

---

## Phase 2 — Auth, session & access control module
**Goal**: Authenticated-testing capability using user-supplied credentials.

- Login flow analysis (session cookie flags, token entropy/expiry)
- Broken object-level access / IDOR checks against discovered endpoints,
  using the credentials the user provided
- Missing-auth detection on discovered endpoints (compares authenticated
  vs. unauthenticated response)

**Exit criteria**: Runs against a test app with known auth flaws
(e.g. an intentionally-vulnerable test target) and correctly finds and
confirms them.

---

## Phase 3 — Secrets, SAST & SCA modules
**Goal**: Code and dependency-level assessment.

- Secrets/hardcoded-credential scan: live endpoints + optional repo scan
  (trufflehog wrapper)
- SAST: Semgrep wrapper with a security-focused ruleset
- SCA: dependency manifest parsing (`requirements.txt`, lockfiles,
  `pom.xml`, `go.mod`, etc. — see D9) as source of truth, known-CVE
  matching, SBOM generation (syft + grype wrapper)

**Exit criteria**: All three modules run against a real (owned) repo +
deployed app and produce confirmed findings with evidence, matching what
the underlying tools report, correlated together.

**This is the v1 / MVP milestone** — Phases 0-3 together are what ships as
"Argos v1."

---

## Phase 4 — Optional logging/monitoring connector layer
**Goal**: Pluggable, non-mandatory enrichment (D5).

- Generic connector interface: MCP-first (use the target tool's own MCP
  server if it has one), generic REST adapter fallback
- Reference implementations for 1-2 common stacks (start with whichever the
  maintainer has real access to test against, e.g. Wazuh) as *examples*,
  not requirements
- Finding enrichment: cross-reference confirmed findings against existing
  alerts/logs from the connected source, flag "no monitoring coverage" gaps

**Exit criteria**: A user with an existing log/monitoring stack can connect
it and see enriched findings; a user with none sees identical Phase 0-3
behavior, unaffected.

---

## Phase 5 — Business logic, spam/abuse & WAF/rate-limit testing
**Goal**: Behavioral, not just static, assessment.

- Rate-limiting / bot-protection probing (safe, non-destructive)
- WAF coverage check (does a known bad payload pattern get blocked)
- Business-logic bypass scenario testing (config-driven scenario definitions
  the user can extend per-app, since this is inherently app-specific)

**Exit criteria**: Demonstrable on a test target with known missing rate
limits / WAF gaps.

---

## Phase 6 — PII exposure & data privacy review
**Goal**: Identify excessive data disclosure.

- Response payload scanning for PII patterns on discovered endpoints
  (using authenticated access where creds are provided)
- Excessive-data-exposure detection (comparing what's returned vs. what
  the UI actually displays/uses)

**Exit criteria**: Correctly flags a test endpoint that over-returns PII.

---

## Phase 7 — CI/CD security & compliance checks
**Goal**: Pipeline-level assessment.

- CI/CD config review (GitHub Actions / GitLab CI as first targets):
  secrets handling, permission scoping, unpinned actions/images
- Basic compliance checklist mapping (e.g. which OWASP ASVS items are
  covered by what's been scanned so far)

**Exit criteria**: Runs against a real repo's CI config and produces
correct, evidence-backed findings.

---

## Phase 8 — Polish, docs, community
**Goal**: Make it genuinely usable by strangers on GitHub.

- Full README rewrite covering every phase actually shipped
- CONTRIBUTING.md with the module-interface guide (D3/extensibility)
- Example reports, example `scope.yaml` files
- Issue templates, module-request template

**Exit criteria**: An outside contributor can add a new module by following
CONTRIBUTING.md without asking questions in an issue first.
