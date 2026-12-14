#!/usr/bin/env bash
# Creates (or updates) the "main: security gates" ruleset from
# .github/rulesets/main-branch-protection.json. Needs admin on the repo.
#
#   scripts/security/apply-ruleset.sh [owner/repo]
#
# integration_id 15368 is the GitHub Actions app: the required checks only
# count when GitHub Actions reports them, so another app or a commit status
# with the same name cannot satisfy them.
set -euo pipefail
REPO="${1:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
FILE="$(dirname "$0")/../../.github/rulesets/main-branch-protection.json"
NAME="$(sed -n 's/^  "name": "\(.*\)",$/\1/p' "$FILE")"
ID="$(gh api "repos/$REPO/rulesets" --jq ".[] | select(.name == \"$NAME\") | .id" | head -n1)"
if [ -n "$ID" ]; then
  gh api -X PUT "repos/$REPO/rulesets/$ID" --input "$FILE" --jq '"updated ruleset \(.id): \(.name) [\(.enforcement)]"'
else
  gh api -X POST "repos/$REPO/rulesets" --input "$FILE" --jq '"created ruleset \(.id): \(.name) [\(.enforcement)]"'
fi
