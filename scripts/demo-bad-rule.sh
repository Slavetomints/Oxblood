#!/usr/bin/env bash
# Open a candidate pull request containing a deliberately bad rule, to show the
# rules pipeline rejecting it.
#
# The rule keys on the DOS stub message present in almost every Windows
# executable, so it matches the goodware corpus. This stands in for a careless
# or poisoned draft: the pipeline should fail it, post the report, and close
# the pull request without a human ever being asked.
#
# usage: scripts/demo-bad-rule.sh
# needs: gh (authenticated), run from inside the repository
set -euo pipefail

REPO="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"
# Candidate branches are candidate/<12 hex chars>. Use the clock so every run
# gets a fresh one.
ID="$(printf '%012x' "$(date +%s)")"
BRANCH="candidate/$ID"
FILE="rules/candidates/$ID.yar"

RULE="$(cat <<YARA
rule CandidateOverlyBroad$ID {
    meta:
        author       = "demo"
        description  = "Deliberately bad: matches the DOS stub found in nearly every PE"
        date         = "$(date -u +%Y-%m-%d)"
        sha256       = "$(printf '%064d' 0)"
        ai_generated = "false"

    strings:
        \$stub = "This program cannot be run in DOS mode"

    condition:
        uint16(0) == 0x5A4D and \$stub
}
YARA
)"

BASE="$(gh api "repos/$REPO/git/ref/heads/main" --jq .object.sha)"
gh api -X POST "repos/$REPO/git/refs" -f ref="refs/heads/$BRANCH" -f sha="$BASE" > /dev/null
gh api -X PUT "repos/$REPO/contents/$FILE" \
  -f message="Demo: deliberately bad candidate rule" -f branch="$BRANCH" \
  -f content="$(printf '%s\n' "$RULE" | base64 -w0)" > /dev/null
gh pr create --repo "$REPO" --head "$BRANCH" --base main \
  --title "Demo: deliberately bad candidate rule ($ID)" \
  --body "Opened by \`scripts/demo-bad-rule.sh\`. This rule matches goodware on purpose. The rules pipeline should fail it and close this pull request."
