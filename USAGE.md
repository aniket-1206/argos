# Using Argos

## 1. Install
```bash
pip install -r requirements.txt
playwright install chromium        # for full CDP network detection
```
Optional external scanners (modules skip cleanly if absent):
`trufflehog` (secrets), `semgrep` (SAST), `syft` + `grype` (SCA/CVE).

## 2. Authorize a target
```bash
cp config/scope.yaml.example scope.yaml
# edit scope.yaml: set your domain and
#   authorization.i_own_or_am_authorized_to_test_this_target: true
# for code scanning, set repo.local_path to a local checkout
```

## 3a. Run via CLI
```bash
argos status                       # scope + which tools are available
argos scan                         # full assessment, prints Markdown
argos scan --module recon          # single module
argos scan --out report.md         # also writes report.md + report.json
```

## 3b. Run via Claude (MCP)
Add `config/mcp-config.example.json` (edit the cwd) to Claude Code / Desktop.
Then in Claude:
> "Call argos_scope_status, then run a full assessment on my domain."

Claude drives it: recon first (which profiles the target), then the
modules that matter for that target type, validating each lead before
reporting. Load `argos_system_prompt` into context first for best results.

## What you get
- Confirmed findings (reproducible evidence attached) grouped by severity
- Unverified leads kept separate — never mixed with confirmed
- A module-coverage table showing exactly what ran, skipped, or errored
- No fabricated results: if it couldn't check, it says "not assessed"
