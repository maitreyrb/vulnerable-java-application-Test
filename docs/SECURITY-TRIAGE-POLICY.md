# Ostorlab PR-comment triage policy

## The problem

The Ostorlab Security Scanner lets anyone with **Write** access mark a finding as
dismissed from a PR comment:

| Command | Aliases | Effect in Ostorlab |
|---|---|---|
| `/false_positive <reason>` | `/false-positive`, `/falsepositive`, `/fp` | Ticket → False Positive |
| `/exception <reason>` | `/exc` | Ticket → Exception (accepted risk) |
| `/open <reason>` | `/reopen`, `/re-open`, `/re_open` | Back to Open |

Ostorlab applies the command immediately. The reason is optional and there is no
approval step. The scan risk rating is then recomputed without the finding, so
`break_on_risk_rating` passes on the next run. Later scans keep the dismissal.
In practice a developer can dismiss their own Critical finding and merge.

## Rules

1. **Developers propose and AppSec approves.** Anyone may reply with `/fp` or
   `/exception`, but the PR cannot merge until an AppSec approver accepts the
   dismissal.
2. **No self-approval.** The approver cannot be the PR author or the person who
   dismissed the finding.
3. **A reason is required.** Give at least 15 characters explaining *why*. For a
   false positive, include evidence; for an exception, name the compensating
   control.
4. **Exceptions expire.** Long-lived exceptions go in `security/exceptions.json`
   with a risk owner and an expiry of at most 90 days.
5. **No tampering.** Do not edit or delete triage comments or Ostorlab
   confirmation replies. Every edit or deletion opens a `security-tamper` issue.
   Dismissing findings to get past the gate is a policy violation.
6. **Break glass.** Only ruleset bypass actors may merge in an emergency. They
   must open a follow-up issue within 1 business day.

## How it is enforced

| Control | File | What it stops |
|---|---|---|
| Triage gate (required commit status `security-triage/decision`) | `.github/workflows/security-triage-gate.yml` | Merging with an unapproved dismissal, including a dismissal made after the gate had passed |
| Approver list and limits | `security/triage-policy.json` (read from the **base** branch) | A PR adding its author as an approver |
| Time-boxed exceptions | `security/exceptions.json` (read from the **base** branch) | Permanent, unreviewed accepted risk |
| Audit trail | `.github/workflows/security-triage-audit.yml` | Silent dismissals and deleted evidence (developers cannot delete issues) |
| Code owners | `.github/CODEOWNERS` | Editing the gate, policy or exceptions without AppSec review |
| Branch ruleset | `.github/rulesets/main-branch-protection.json` | Merging without the checks, spoofed checks (pinned to GitHub Actions) and admin bypass |

### Approving a dismissal

- **For one PR:** an approver replies in the scanner's thread with
  `/appsec-approve <reason>`. The approval must come after the dismissal and
  must not be edited.
- **For a longer exception:** AppSec opens a PR that adds an entry to
  `security/exceptions.json`, using the `_example` entry as a template. Once it
  merges, every PR that touches the finding passes.
- **To withdraw a dismissal:** reply `/reopen`.

### Detection queries

- All triage activity: `is:issue label:security-triage-audit`
- Tampering: `is:issue label:security-tamper`
- Self-triage: audit issues that contain "The PR author triaged a finding on
  their own pull request"

## Known limits

- **Severity:** the scanner's line comments carry no severity, so the gate
  requires approval for **every** dismissal. Narrow this by severity once
  Ostorlab exposes it, or by looking up `ostorlab-vulnerability-id` through the
  Ostorlab API.
- **Personal repository:** org-level *required workflows*, team approvers and
  merge queues are only available to organisations. Until the repo moves to
  one, the gate itself is protected by CODEOWNERS and the ruleset.
- **Workflow-file trust:** workflows triggered by `pull_request` and by
  review comments run the YAML from the PR's own head commit. The gate
  therefore decides only from the default-branch copy, started through
  `workflow_run` by `security-triage-trigger.yml` (`pull_request_target` is
  blocked on public repositories by default). A PR could still
  *add* a workflow that posts a fake `security-triage/decision` status, so
  the CODEOWNERS rule on `/.github/` with required code-owner review is
  essential. In an organisation, also enforce the gate as a ruleset *required
  workflow* from a central repository.
- **Triage outside PRs:** dismissals made in the Ostorlab UI never pass through
  GitHub. Review Ostorlab's False Positive and Exception tickets and the audit
  log (`auditActions` API) every month.
- **Vendor requests** for Ostorlab: a setting to disable or restrict PR triage
  to certain teams, an approval mode, blocking self-triage on High and Critical
  findings, a mandatory reason, expiring exceptions, and a dedicated audit
  action for triage.

## Test plan

Prerequisite: a second GitHub account (the "AppSec tester") added as a
collaborator and listed in `security/triage-policy.json` → `approvers.users`.

| # | Do | Expect |
|---|---|---|
| 1 | Open a PR that the scanner comments on, and triage nothing | Gate ✅ |
| 2 | As the PR author, reply `/fp test` to a scanner line comment | Ostorlab confirms; gate ❌; audit issue created |
| 3 | Re-run the Ostorlab job | Ostorlab may pass now, but the gate stays ❌ and the merge stays blocked |
| 4 | As the PR author, reply `/appsec-approve ok` | Gate ❌ ("no self-approval") |
| 5 | As the AppSec tester, reply `/appsec-approve verified: test fixture` | Gate ✅ |
| 6 | Edit or delete the approval | `security-tamper` issue; edited approval ignored, gate ❌ |
| 7 | Delete Ostorlab's "Marked as …" reply | `security-tamper` issue; gate ❌ ("no Ostorlab confirmation") |
| 8 | Reply `/reopen` | Gate ✅ (the finding counts against Ostorlab's risk gate again) |
| 9 | Add an entry for the ticket to `security/exceptions.json` on `main` | Gate ✅ until the expiry date |
