# Local AI DevSecOps pipeline

A local reference implementation of the AI Change Assurance architecture. It uses open-source deterministic scanners, optional advisory AI through Kimi, OPA policy-as-code, SPDX SBOM generation, and a source-digest-bound evidence bundle.

**This is a local advisory gate, not a replacement for protected branches, CI/CD, human review, or deployment admission.**

## Components

| Layer | Tool | Purpose |
|---|---|---|
| Secrets | Gitleaks | Scans source/Git history and redacts detected secrets in its JSON report |
| SAST | Semgrep OSS | Runs the `p/default` registry rules locally |
| Dependencies and IaC | Trivy | Finds known vulnerabilities and misconfigurations |
| SBOM | Syft | Generates SPDX JSON from the source tree |
| Policy | Open Policy Agent | Denies blocking findings and incomplete required scans |
| Optional advisory AI | Kimi API | Explains top finding metadata using `kimi-for-coding` |
| Evidence/signing | Python + optional Sigstore Cosign | Hashes artifacts/source and optionally signs the manifest |
| Agents | Local Python workflows | Risk routing, triage, remediation planning, evidence and optional AI review |

Images are version-pinned in `config.json`. For production, also pin and verify image digests.

## Prerequisites

- Python 3.11+; no third-party Python packages are required.
- Docker Desktop with its Linux-container daemon running.
- Internet access on the first run to pull images, Semgrep rules, and Trivy vulnerability data.
- Optional: a Kimi Code API key for AI explanations.

The scanner containers receive the source as a **read-only mount**. Repository build scripts, package lifecycle scripts, tests, and generated code are not executed. The default telemetry is local; Semgrep rules and Trivy databases are downloaded, but source is not intentionally uploaded by this orchestrator.

## Quick start

From this directory:

```bash
python devsecops.py doctor
python devsecops.py scan /path/to/application
```

On Windows PowerShell:

```powershell
python devsecops.py doctor
python devsecops.py scan C:\path\to\application
```

To scan this pipeline itself:

```bash
python devsecops.py scan .
```

The command prints `ALLOW` or `DENY` and creates `.devsecops-results/<run-id>/` outside the scanned source tree (adjacent to the tool when necessary) containing:

```text
findings.json             Normalized findings without Gitleaks secret values
coverage.json             Success/failure status for every required scanner
policy-input.json         Complete deterministic OPA input
opa-result.json           Raw OPA response
decision.json             Allow/deny decision and violations
report.html               Human-readable local report
agents/risk.json          Deterministic protected-path/risk routing
agents/triage.json        Severity/category counts and finding groups
agents/remediation.json   Bounded remediation and validation recommendations
agents/kimi-review.json    Optional, untrusted advisory Kimi explanations
raw/                      Original scanner output; treat as sensitive
sbom/sbom.spdx.json       Source dependency inventory
evidence/manifest.json    Source/artifact/policy hashes, images and coverage
logs/                     Scanner stdout/stderr and operational errors
```

### Exit codes

- `0`: all required scans completed and policy allows the change.
- `1`: scans completed, but policy denies the change.
- `2`: operational/coverage failure, policy-engine failure, or requested signing failure. **Never interpret this as a pass.**

## Enable the Kimi review agent

Create an API key in the Kimi Code Console, then set it without committing it:

```bash
export KIMI_API_KEY='your-key'
python devsecops.py scan /path/to/application --ai
```

On Windows PowerShell, use `$env:KIMI_API_KEY = 'your-key'`. The default provider is `kimi-for-coding` at `https://api.kimi.ai/coding/v1`; use `https://api.kimi.com/coding/v1` in China. Add `--require-ai` when a missing or failed Kimi review should return exit code `2`.

Only finding metadata—not raw source, prompts, or secrets—is sent to Kimi. API hosts are restricted to official HTTPS Kimi endpoints. AI explanations are explicitly advisory and are excluded from OPA input; they cannot suppress findings, change severity, or approve a release.

## Optional evidence signing

Use an existing protected Cosign private key. Do not commit it to the source repository:

```bash
python devsecops.py scan /path/to/application --cosign-key /secure/path/cosign.key
```

If the key has a password, set `COSIGN_PASSWORD` in the invoking environment. The pipeline writes `evidence/manifest.sig`. Signing failure returns exit code `2`. This offline signature provides tamper evidence only when verifiers independently trust the corresponding public key; it does not prove that code is safe.

## Change release policy

`config.json` defines blocking severities. `policy/release.rego` currently denies:

1. Any finding at a configured blocking severity.
2. Any required scanner whose status is not `success`.

A failed, timed-out, partial, or missing scan therefore cannot become a clean result. Start in shadow mode for real repositories, tune only through reviewed configuration changes, and use time-bound human-approved exceptions rather than deleting findings.

## Agents included

| Agent | Implementation and authority |
|---|---|
| Risk router | Deterministically identifies CI/CD, deployment, authorization, cryptography, dependency and agent-configuration paths; recommends reviewers |
| Findings triage | Deterministically normalizes, groups and prioritizes findings; cannot suppress them |
| Remediation planner | Produces guidance and a required validation sequence; does not modify files |
| Optional Kimi reviewer | Uses Kimi for short metadata-only explanations; output remains untrusted and non-authoritative |
| Evidence agent | Binds results to a source digest, policy/tool versions and artifact hashes; optional Cosign signature |
| Policy gate | OPA, not an LLM, makes the local allow/deny decision |

The recommended next agents are a read-only PR triage adapter, an isolated draft-PR remediation worker, a pre-install package firewall, and a scoped DAST/fuzzing agent. They should be separate workflows with least-privilege identities, not one unrestricted agent.

## Deliberate limits

- No direct production deployment, autonomous merge, patch application, or self-approval.
- No claim of universal IDE/agent enforcement; no endpoint hook adapter is installed by this MVP.
- No DAST/fuzzing yet; add them in isolated environments for suitable applications.
- Syft produces an SBOM, not build provenance or a vulnerability-free assertion.
- Results contain sensitive paths and vulnerability data; protect and periodically delete them.
- Local results can be bypassed. Repeat checks centrally and verify the exact built artifact digest before deployment.

## Optional pre-push hook

A full scan may be too slow for every commit. After tuning, a repository-local hook can invoke this pipeline before push, but it remains bypassable (`git push --no-verify`). Server-side push protection and required CI checks are still mandatory. Do not install hooks into client repositories without their approval.
