# DECISIONS.md — Argos Architecture Decision Record

Each entry: **Decision → Why → Alternatives considered → Rejected because**

---

## D1. Ship as an MCP server, not a CLI-only tool

**Decision**: Argos's primary interface is an MCP server exposing each
assessment capability as a tool. A thin CLI wrapper exists for people who
just want to run it standalone without an MCP client.

**Why**: MCP is the interface that lets this work identically inside Claude
Code, Claude Desktop, and any Claude API integration, without three
separate integration paths. It also means Argos never has to implement its
own reasoning/orchestration loop — Claude does that, Argos just does the
technical work and hands back structured results.

**Alternatives considered**: Standalone CLI invoked as a Claude Code skill;
a Claude-API-driven orchestrator that calls out to Claude itself.

**Rejected because**: A CLI-only skill only works inside Claude Code. An
orchestrator that calls Claude itself means every user needs to plug in
their own API key at the harness level and it can't be driven
conversationally from inside an existing Claude session — worse UX for the
exact audience (people already using Claude) this is built for.

---

## D2. Model-agnostic MCP layer, Opus-tuned validation logic

**Decision**: The MCP tools themselves don't care which model calls them.
The evidence-validation step (deciding whether a raw scanner hit is a real,
confirmed finding) is a prompt/reasoning layer that ships with the project
and is written and evaluated against Opus-tier reasoning, because
false-positive triage is exactly the kind of judgment call that benefits
from a stronger model.

**Why**: Keeps the project useful to anyone with any Claude access, while
being honest that the quality of "is this actually exploitable" judgment
scales with model capability.

**Alternatives considered**: Hardcode to a specific model/version.

**Rejected because**: Ties the project's usefulness to Anthropic's release
cadence and excludes people on smaller plans from using the recon/scan
tools even if they don't need the sharpest validation reasoning.

---

## D3. Python core, shell out to best-in-class open-source scanners

**Decision**: Argos itself is Python (MCP SDK, orchestration, report
generation). It does not reimplement scanning logic — it wraps and
orchestrates existing, trusted open-source tools (e.g. subfinder/amass for
recon, nuclei for templated checks, testssl.sh for TLS, semgrep for SAST,
syft+grype for SCA/SBOM, trufflehog for secrets).

**Why**: Reinventing scanners is a waste of effort and a security risk in
itself (untested home-grown scanners). Python has first-class MCP SDK
support and is the language most likely to attract outside contributors
for a security tool. Shelling out to well-maintained Go binaries gives
speed without giving up Python's ergonomics for the orchestration/reasoning
layer.

**Alternatives considered**: Node/TypeScript (matches other personal
projects); Rust (matches prior MCP bridge work, faster).

**Rejected because**: Node's security-tooling ecosystem is thinner than
Python's. Rust would be faster but raises the contribution barrier for an
open-source security project — most people who'd want to add a new module
know Python, not Rust.

---

## D4. Hard scope-authorization gate before any scan runs

**Decision**: Argos refuses to execute any assessment module unless a
`scope.yaml` file exists with an explicit ownership/authorization
attestation for the target domain(s). This check happens in code, not just
as a README warning, and cannot be bypassed by a prompt telling Claude to
"just scan this other domain too."

**Why**: This tool does real reconnaissance and, with credentials,
authenticated testing. Distributing it openly without an enforced
authorization gate would make it trivially misusable against domains the
runner doesn't own.

**Alternatives considered**: Rely on a README disclaimer only ("only use on
domains you own").

**Rejected because**: Disclaimers don't stop misuse; a code-level gate at
least raises the bar and keeps the project defensible as a legitimate,
authorized-use-only tool.

---

## D5. No SIEM/logging vendor is a hard dependency; connectors are pluggable and optional

**Decision**: Logging/monitoring integration (Wazuh, Kibana/ELK, Datadog,
CloudWatch, whatever the user already runs) is an **optional module**. If
the user has such a tool, Argos asks for read credentials or an existing
MCP connector for it and uses it as a read-only enrichment signal. If not,
Argos runs fully standalone.

**Why**: Early framing of this project assumed Wazuh + Kibana specifically.
Hardcoding to those would exclude anyone not already running that exact
stack (most self-hosters and small teams aren't). A generic, optional,
pluggable connector interface (MCP-first, generic REST fallback) serves the
same underlying need — "correlate findings with real monitoring data" —
without a hard dependency.

**Alternatives considered**: Ship first-class Wazuh + Kibana connectors as
part of core.

**Rejected because**: Deferred to a later phase as *optional* first-class
connectors (see PHASES.md) once the core assessment engine is solid — v1
core should work for someone with zero logging infrastructure at all.

---

## D6. Every "confirmed finding" requires reproducible evidence

**Decision**: Raw output from any wrapped scanner is never reported
directly as a finding. It's held as an "unconfirmed signal" until either
(a) a second independent tool/technique corroborates it, or (b) a live,
reproducible technical check confirms it (e.g. an actual unauthenticated
HTTP request returning the flagged data, not just a nuclei template match).
The report includes the exact reproduction steps for every confirmed item.

**Why**: This was explicit in the original scope requirement — findings
must be validated with reproducible technical evidence, not just flagged.
It's also what separates a genuinely useful report from a 400-line nuclei
dump nobody reads.

**Alternatives considered**: Report all raw tool output with confidence
scores only.

**Rejected because**: Confidence scores without reproduction steps still
leave the user doing manual triage — the whole point is to remove that
burden.

---

## D7. License: Apache-2.0

**Decision**: Apache-2.0 over MIT.

**Why**: Apache-2.0 includes an explicit patent grant and patent-retaliation
clause, which matters more for a security tool than for typical open-source
projects — it gives contributors and users clearer protection. It's also
the norm for comparable projects (e.g. many OWASP tools, Semgrep itself).

**Alternatives considered**: MIT (simpler, more permissive-feeling).

**Rejected because**: The patent protection is worth the extra clause
length for a security-focused codebase.

---

## D8. Network-level detection via Chrome DevTools Protocol, not raw scanners alone

**Decision**: All web-facing network-level detection (headers, mixed
content, cert evaluation, third-party requests, console-leaked info) is
performed by driving a real headless Chrome instance over the Chrome
DevTools Protocol (CDP), rather than relying only on raw socket/CLI
scanners like naabu or a manual `curl` of the TLS handshake. CLI scanners
are kept only for raw port discovery outside the browser's reach.

**Why**: A CLI tool infers headers and cert config from a raw handshake,
which misses anything that only shows up when a real browser actually
renders the page — third-party scripts pulled in client-side, mixed-content
warnings, how CSP is actually enforced (vs. just present in a header),
console errors that leak stack traces or internal URLs. CDP gives Argos the
same view a real attacker's browser (or a real user's browser) would have,
which is a materially different and more accurate signal than a raw
handshake.

**Alternatives considered**: Rely on CLI tools (nuclei/testssl.sh) alone for
all header/TLS/mixed-content checks.

**Rejected because**: CLI-only misses runtime/client-side behavior entirely
— exactly the kind of gap that turns into a false "all clear" on a page
that's actually pulling in an insecure third-party script at load time.

---

## D9. SCA reads dependency manifests as source of truth, not runtime fingerprinting

**Decision**: Outdated-component and CVE detection is driven by parsing the
target's actual dependency manifest files (`requirements.txt`, lockfiles,
`pom.xml`, `go.mod`, etc.) via syft (SBOM generation) + grype (CVE
matching), rather than guessing versions from runtime fingerprinting
(response headers, error pages, etc.).

**Why**: Manifest-based detection is exact — it tells you the real
installed version, not a guess from a banner that may be spoofed or
outdated itself. This was explicit in the original scope ("SCA, vulnerable
dependencies & outdated packages — SBOM").

**Alternatives considered**: Runtime version fingerprinting as the primary
signal.

**Rejected because**: Fingerprinting is a reasonable *supplementary* signal
when no repo is available, but it's noisy and shouldn't be the primary
source when the real manifest can just be read directly.
