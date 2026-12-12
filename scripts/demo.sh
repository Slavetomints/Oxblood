#!/usr/bin/env bash
# Run the whole Oxblood demo from one terminal, in a form meant for a room.
#
# Walks the seven steps in docs/demo.md: uploads the samples, waits for each
# stage, and shows what happened in plain words. It stops before each step so
# you can talk. The one thing it will not do is approve the rule: that click
# is yours, in the CodePipeline console, and the script waits for it.
#
# usage: scripts/demo.sh [--family NAME] [--a NN] [--b NN] [--from STEP]
#                        [--no-pause] [--no-clear]
#
#   --family NAME  synthetic family to use (default: copperjackal). It must
#                  not have a live rule yet.
#   --a NN         variant uploaded first, the one a rule is drafted from
#                  (default: 07)
#   --b NN         variant uploaded after the rule ships (default: 08)
#   --from STEP    start at step 1 to 7, to resume after a problem
#   --no-pause     do not wait for Enter between steps
#   --no-clear     do not clear the screen between steps
#
# needs: aws (logged in), gh (authenticated), jq, cargo; run inside the repo
set -euo pipefail

FAMILY=copperjackal
A=07
B=08
FROM=1
PAUSE=1
CLEAR=1
while [ $# -gt 0 ]; do
  case "$1" in
    --family) FAMILY="$2"; shift 2 ;;
    --a) A="$2"; shift 2 ;;
    --b) B="$2"; shift 2 ;;
    --from) FROM="$2"; shift 2 ;;
    --no-pause) PAUSE=0; shift ;;
    --no-clear) CLEAR=0; shift ;;
    -h | --help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

export AWS_REGION="${AWS_REGION:-us-east-1}"
PIPELINE=oxblood-rules
TABLE=oxblood-results
DEMO_DIR=/tmp/oxblood-demo
TOTAL=7

# ------------------------------------------------------------------ output
if [ -t 1 ]; then
  TTY=1
  B_="$(tput bold)"; D_="$(tput dim)"; R_="$(tput sgr0)"
  RED="$(tput setaf 1)"; GRN="$(tput setaf 2)"; YEL="$(tput setaf 3)"
  CYN="$(tput setaf 6)"; MAG="$(tput setaf 5)"
  COLS="$(tput cols)"
else
  TTY=0; B_=""; D_=""; R_=""; RED=""; GRN=""; YEL=""; CYN=""; MAG=""; COLS=100
fi
[ "$COLS" -gt 110 ] && COLS=110
RULE_LINE="$(printf '%*s' "$COLS" '' | tr ' ' '-')"

die() {
  [ "$TTY" -eq 1 ] && printf '\r\033[K'
  printf '\n  %s%sSTOPPED%s  %s\n\n' "$B_" "$RED" "$R_" "$1" >&2
  exit 1
}

pause() {
  [ "$PAUSE" -eq 1 ] || return 0
  printf '\n  %spress Enter for step %s: %s%s ' "$D_" "$1" "$2" "$R_"
  read -r _
}

# Screen header for a step: number, title, and one line on what to watch.
banner() {
  local n="$1" title="$2" what="$3"
  STEP_START="$(date +%s)"
  if [ "$CLEAR" -eq 1 ] && [ "$TTY" -eq 1 ]; then clear; else printf '\n'; fi
  printf '%s%s%s\n' "$D_" "$RULE_LINE" "$R_"
  printf '  %s%sOXBLOOD%s  %slive demo%s%*s%sstep %s of %s%s\n' \
    "$B_" "$RED" "$R_" "$D_" "$R_" $((COLS - 34)) '' "$D_" "$n" "$TOTAL" "$R_"
  printf '%s%s%s\n\n' "$D_" "$RULE_LINE" "$R_"
  printf '  %s%s%s\n' "$B_" "$title" "$R_"
  printf '  %s%s%s\n\n' "$D_" "$what" "$R_"
}

# A labelled line: "  label     value".
field() { printf '  %s%-12s%s %s\n' "$D_" "$1" "$R_" "$2"; }
event() { printf '  %s>%s %s\n' "$CYN" "$R_" "$1"; }
done_step() {
  local secs=$(($(date +%s) - STEP_START))
  RESULTS+=("$(printf '%s|%s|%s' "$1" "$2" "$secs")")
  printf '\n  %s%s%s\n' "$B_" "$2" "$R_"
}

# A line that rewrites itself in place on a terminal (timers, progress).
live() {
  if [ "$TTY" -eq 1 ]; then
    printf '\r\033[K  %s' "$1"
  elif [ "$1" != "${LAST_LIVE:-}" ]; then
    printf '  %s\n' "$1"
  fi
  LAST_LIVE="$1"
}
live_end() { [ "$TTY" -eq 1 ] && printf '\n'; LAST_LIVE=""; return 0; }
live_clear() { [ "$TTY" -eq 1 ] && printf '\r\033[K'; LAST_LIVE=""; return 0; }
clock() { printf '%d:%02d' $(($1 / 60)) $(($1 % 60)); }

RESULTS=()

# ------------------------------------------------------------------ AWS bits
# Newest scan of a file, but only if it happened at or after $2 (UTC, ISO).
scan_result() {
  aws dynamodb query --table-name "$TABLE" \
    --key-condition-expression 'pk = :p AND begins_with(sk, :s)' \
    --expression-attribute-values "{\":p\":{\"S\":\"SAMPLE#$1\"},\":s\":{\"S\":\"SCAN#\"}}" \
    --no-scan-index-forward --limit 1 --output json |
    jq -c --arg since "SCAN#$2" '.Items[] | select(.sk.S >= $since)
      | {status: .status.S, matches: [.matches.L[]?.S], ruleset: .ruleset_version.S[0:8]}'
}

# Upload a file and wait for its verdict. Sets STATUS and MATCHES.
submit() {
  local file="$1" key="$2" sha since start verdict="" t
  sha="$(sha256sum "$file" | cut -d' ' -f1)"
  since="$(date -u -d '-5 seconds' +%FT%T)"
  start="$(date +%s)"
  field "file" "$key"
  field "sha256" "${sha:0:16}..."
  aws s3 cp "$file" "s3://$SAMPLES/$key" --only-show-errors
  for _ in $(seq 1 30); do
    t=$(($(date +%s) - start))
    live "${D_}uploaded, scanning in an isolated Lambda... ${t}s${R_}"
    verdict="$(scan_result "$sha" "$since")"
    [ -n "$verdict" ] && break
    sleep 2
  done
  live_clear
  [ -n "$verdict" ] || die "no scan result for $key after 60s. Check: aws logs tail /aws/lambda/oxblood-analyzer --since 5m"
  STATUS="$(jq -r .status <<<"$verdict")"
  MATCHES="$(jq -r '.matches | join(", ")' <<<"$verdict")"
  t=$(($(date +%s) - start))
  if [ "$STATUS" = MATCHED ]; then
    field "verdict" "${B_}${RED}DETECTED${R_}  by ${B_}$MATCHES${R_}"
  elif [ "$STATUS" = UNMATCHED ]; then
    field "verdict" "${B_}${YEL}NO MATCH${R_}  no rule covers this file yet"
  else
    field "verdict" "${B_}$STATUS${R_}"
  fi
  field "time" "${t}s from upload to verdict"
}

# The pipeline run that tested commit $1. Waits up to $2 seconds for it.
find_execution() {
  local commit="$1" start id
  start="$(date +%s)"
  while [ $(($(date +%s) - start)) -lt "$2" ]; do
    id="$(aws codepipeline list-pipeline-executions --pipeline-name "$PIPELINE" \
      --max-items 15 --output json 2> /dev/null |
      jq -r --arg c "$commit" '[.pipelineExecutionSummaries[]
        | select(any(.sourceRevisions[]?; .revisionId == $c))][0].pipelineExecutionId // empty')"
    if [ -n "$id" ]; then live_clear >&2; echo "$id"; return 0; fi
    live "${D_}waiting for the pipeline to start... $(clock $(($(date +%s) - start)))${R_}" >&2
    sleep 4
  done
  live_end >&2
  return 1
}

# One stage as a coloured word.
stage() {
  local name="$1" st="$2" human="${3:-}"
  case "$st" in
    Succeeded) printf '%s%s done%s' "$GRN" "$name" "$R_" ;;
    InProgress)
      if [ -n "$human" ]; then printf '%s%s%s waiting for a human%s' "$B_" "$YEL" "$name" "$R_"
      else printf '%s%s%s running%s' "$B_" "$YEL" "$name" "$R_"; fi ;;
    Failed) printf '%s%s%s FAILED%s' "$B_" "$RED" "$name" "$R_" ;;
    *) printf '%s%s%s' "$D_" "$name" "$R_" ;;
  esac
}

# Follow run $1 on one live line. Mode "approval" returns once a human is
# being asked; mode "done" returns once the run is over. Returns 1 if the run
# failed, 2 on timeout.
watch_run() {
  local exec="$1" mode="$2" start overall st src tst apr dep sep
  start="$(date +%s)"
  sep="${D_}  >  ${R_}"
  while [ $(($(date +%s) - start)) -lt 900 ]; do
    overall="$(aws codepipeline get-pipeline-execution --pipeline-name "$PIPELINE" \
      --pipeline-execution-id "$exec" --query pipelineExecution.status --output text 2> /dev/null)" ||
      die "lost access to AWS (credentials probably expired). Run 'aws login', then: scripts/demo.sh --family $FAMILY --a $A --b $B --from 5"
    st="$(aws codepipeline list-action-executions --pipeline-name "$PIPELINE" \
      --filter "pipelineExecutionId=$exec" --output json 2> /dev/null |
      jq -r '.actionExecutionDetails | reverse | map({(.stageName): .status}) | add // {}
        | [.Source, ."Validate-and-Test", .Approve, .Deploy] | map(. // "none") | @tsv')"
    IFS=$'\t' read -r src tst apr dep <<<"$st"
    live "$(stage "pull request" "$src")$sep$(stage tests "$tst")$sep$(stage approval "$apr" human)$sep$(stage ship "$dep")   ${D_}$(clock $(($(date +%s) - start)))${R_}"
    case "$overall" in
      Succeeded) live_end; return 0 ;;
      Failed | Cancelled | Stopped | Stopping | Superseded) live_end; return 1 ;;
    esac
    if [ "$mode" = approval ] && [ "$apr" = InProgress ]; then live_end; return 0; fi
    sleep 3
  done
  live_end
  return 2
}

# Open the deliberately bad pull request. Sets BAD_URL and BAD_PR.
open_bad_pr() {
  BAD_URL="$("$(dirname "$0")/demo-bad-rule.sh" 2> /dev/null | grep -Eo 'https://github.com/[^ ]+/pull/[0-9]+' | tail -1)"
  [ -n "$BAD_URL" ] || die "could not open the bad-rule pull request"
  BAD_PR="${BAD_URL##*/}"
}
BAD_URL=""
BAD_EARLY=0

ruleset_version() {
  aws s3api head-object --bucket "$RULESETS" --key ruleset.yar \
    --query VersionId --output text | cut -c1-8
}

# Print the YARA rule a pull request adds, lightly coloured.
show_rule() {
  local pr="$1" path ref
  path="$(gh pr view "$pr" --repo "$REPO" --json files --jq '[.files[].path | select(endswith(".yar"))][0] // empty' 2> /dev/null)"
  ref="$(gh pr view "$pr" --repo "$REPO" --json headRefOid --jq .headRefOid 2> /dev/null)"
  [ -n "$path" ] || return 0
  printf '\n'
  gh api "repos/$REPO/contents/$path?ref=$ref" --jq .content 2> /dev/null | base64 -d |
    grep -Ev '^[[:space:]]*(date|sha256|description)[[:space:]]*=' | cut -c1-$((COLS - 8)) | while IFS= read -r line; do
      case "$line" in
        rule\ *) printf '  %s|%s  %s%s%s\n' "$D_" "$R_" "$B_" "$line" "$R_" ;;
        *meta:* | *strings:* | *condition:*) printf '  %s|%s  %s%s%s\n' "$D_" "$R_" "$CYN" "$line" "$R_" ;;
        *'$'*=*) printf '  %s|%s  %s%s%s\n' "$D_" "$R_" "$YEL" "$line" "$R_" ;;
        *ai_generated*) printf '  %s|%s  %s%s%s\n' "$D_" "$R_" "$MAG" "$line" "$R_" ;;
        *) printf '  %s|%s  %s\n' "$D_" "$R_" "$line" ;;
      esac
    done
  printf '\n'
}

# Print the test report the pipeline posted on a pull request as a table.
show_report() {
  local pr="$1" body
  body="$(gh pr view "$pr" --repo "$REPO" --json comments --jq '.comments[-1].body' 2> /dev/null)"
  printf '\n'
  grep '^| ' <<<"$body" | tail -n +3 | while IFS='|' read -r _ check result detail _; do
    check="$(xargs <<<"$check")"; result="$(xargs <<<"$result")"; detail="$(sed 's/^ *//; s/ *$//' <<<"$detail")"
    detail="$(cut -c1-$((COLS - 36)) <<<"$detail")"
    if [ "$result" = Pass ]; then result="${GRN}pass${R_}"; else result="${B_}${RED}FAIL${R_}"; fi
    printf '  %-24s %s   %s%s%s\n' "$check" "$result" "$D_" "$detail" "$R_"
  done
}

# ------------------------------------------------------------------ preflight
for tool in aws gh jq cargo sha256sum; do
  command -v "$tool" > /dev/null || die "$tool is not installed"
done
ACCT="$(aws sts get-caller-identity --query Account --output text 2> /dev/null)" ||
  die "AWS credentials are missing or expired. Run: aws login"
gh auth status > /dev/null 2>&1 || die "gh is not logged in. Run: gh auth login"
SAMPLES="oxblood-samples-$ACCT-$AWS_REGION"
RULESETS="oxblood-rulesets-$ACCT-$AWS_REGION"
REPO="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"
CONSOLE="https://$AWS_REGION.console.aws.amazon.com/codesuite/codepipeline/pipelines/$PIPELINE/view?region=$AWS_REGION"

if [ ! -f "$DEMO_DIR/$FAMILY-$A.exe" ] || [ ! -f "$DEMO_DIR/eicar.com" ]; then
  cargo run -q -p oxblood-testbed -- "$DEMO_DIR" --variants 12 --eicar > /dev/null
fi
FILE_A="$DEMO_DIR/$FAMILY-$A.exe"
FILE_B="$DEMO_DIR/$FAMILY-$B.exe"
[ -f "$FILE_A" ] && [ -f "$FILE_B" ] || die "no such sample: $FAMILY variants $A and $B"
SHA_A="$(sha256sum "$FILE_A" | cut -d' ' -f1)"
BRANCH="candidate/${SHA_A:0:12}"

if [ "$FROM" -le 2 ]; then
  if gh api "repos/$REPO/git/ref/heads/$BRANCH" > /dev/null 2>&1 ||
    gh api "repos/$REPO/contents/rules/candidates/${SHA_A:0:12}.yar" > /dev/null 2>&1; then
    die "$FAMILY-$A.exe was already drafted once. Pick another with --family or --a."
  fi
  busy="$(aws codepipeline list-pipeline-executions --pipeline-name "$PIPELINE" --max-items 5 \
    --output json | jq '[.pipelineExecutionSummaries[] | select(.status == "InProgress")] | length')"
  [ "$busy" -eq 0 ] || die "the rules pipeline already has a run in progress. Finish or stop it first: $CONSOLE"
fi
RULESET_START="$(ruleset_version)"

if [ "$CLEAR" -eq 1 ] && [ "$TTY" -eq 1 ]; then clear; fi
printf '%s%s%s\n' "$D_" "$RULE_LINE" "$R_"
printf '  %s%sOXBLOOD%s  %slive demo%s\n' "$B_" "$RED" "$R_" "$D_" "$R_"
printf '%s%s%s\n\n' "$D_" "$RULE_LINE" "$R_"
printf '  A detection pipeline that drafts its own YARA rules,\n'
printf '  tests them, and ships them once a human approves.\n\n'
field "ready" "${GRN}AWS and GitHub connected${R_}"
field "samples" "harmless synthetic ${B_}$FAMILY${R_} builds, plus the EICAR test file"
field "ruleset" "version $RULESET_START"

# ------------------------------------------------------------------- step 1
if [ "$FROM" -le 1 ]; then
  pause 1 "a known threat"
  banner 1 "A known threat is caught" \
    "The EICAR antivirus test file. There is already a rule for it."
  submit "$DEMO_DIR/eicar.com" eicar-demo.com
  [ "$STATUS" = MATCHED ] || die "EICAR should be detected, got $STATUS"
  event "Discord: \"Rule match\""
  done_step 1 "Known file, existing rule: detected."
fi

# ------------------------------------------------------------------- step 2
if [ "$FROM" -le 2 ]; then
  pause 2 "an unknown sample"
  banner 2 "An unknown sample slips through" \
    "A build of the $FAMILY family. Nothing in the ruleset knows it."
  submit "$FILE_A" "$FAMILY-$A.exe"
  [ "$STATUS" = UNMATCHED ] ||
    die "expected no match, got $STATUS. $FAMILY already has a live rule; rerun with another --family."
  done_step 2 "No rule matched. That miss is what wakes up the drafter."
fi

# ------------------------------------------------------------------- step 3
if [ "$FROM" -le 5 ]; then
  [ "$FROM" -le 3 ] && pause 3 "the model drafts a rule"
  banner 3 "The model drafts a rule" \
    "Claude on Bedrock gets features pulled from the file (never the file) and writes a YARA rule."
  PR=""
  start="$(date +%s)"
  while [ $(($(date +%s) - start)) -lt 180 ]; do
    PR="$(gh pr list --repo "$REPO" --head "$BRANCH" --state all --json number --jq '.[0].number // empty' 2> /dev/null)"
    [ -n "$PR" ] && break
    live "${D_}drafting... $(clock $(($(date +%s) - start)))${R_}"
    sleep 4
  done
  live_clear
  [ -n "$PR" ] || die "no pull request after 3 minutes. Check: aws logs tail /aws/lambda/oxblood-drafter --since 5m"
  HEAD="$(gh pr view "$PR" --repo "$REPO" --json headRefOid --jq .headRefOid 2> /dev/null)"
  field "pull request" "#$PR  ${D_}https://github.com/$REPO/pull/$PR${R_}"
  show_rule "$PR"
  done_step 3 "A rule, written by a model, opened as a pull request for review."
fi

# ------------------------------------------------------------------- step 4
if [ "$FROM" -le 5 ]; then
  [ "$FROM" -le 4 ] && pause 4 "the rule is tested"
  banner 4 "The rule is put through the gauntlet" \
    "Compile, safety checks, 272 clean programs it must not match, and the sample it must match."
  EXEC="$(find_execution "$HEAD" 180)" ||
    die "the pipeline never started. Check the AWS Connector app is installed (docs/setup.md section 4)."
  rc=0; watch_run "$EXEC" approval || rc=$?
  [ "$rc" -eq 0 ] || die "the candidate rule did not pass. Report: https://github.com/$REPO/pull/$PR"
  show_report "$PR"
  event "Discord: \"started testing a candidate rule\", then \"Approval needed\""
  done_step 4 "Every check passed. Passing only earns a human review."
fi

# ------------------------------------------------------------------- step 5
if [ "$FROM" -le 5 ]; then
  banner 5 "A human decides" \
    "Nothing ships without a person approving it in CodePipeline."
  BEFORE="$(ruleset_version)"
  # Start step 7's bad rule now: its tests run while we wait on the human,
  # which saves about a minute. The pipeline queues per stage, so it never
  # touches this approval.
  if [ "$FROM" -le 7 ] && [ -z "$BAD_URL" ]; then open_bad_pr; BAD_EARLY=1; fi
  rc=0; watch_run "$EXEC" done || rc=$?
  [ "$rc" -eq 0 ] || die "the run did not finish (rejected, cancelled, or timed out). See $CONSOLE"
  AFTER="$(ruleset_version)"
  printf '\n'
  field "pull request" "#$PR merged"
  field "ruleset" "$BEFORE  ->  ${B_}${GRN}$AFTER${R_}"
  event "Discord: \"shipped a new ruleset\""
  done_step 5 "Approved, merged, and live. No code was redeployed."
fi

# ------------------------------------------------------------------- step 6
if [ "$FROM" -le 6 ]; then
  pause 6 "a new build of the same family"
  banner 6 "The next build is caught" \
    "A different build of $FAMILY. Its hash has never been seen before."
  submit "$FILE_B" "$FAMILY-$B.exe"
  [ "$STATUS" = MATCHED ] || die "expected a detection, got $STATUS"
  event "Discord: \"Rule match\""
  done_step 6 "Caught by a rule that did not exist a few minutes ago."
fi

# ------------------------------------------------------------------- step 7
if [ "$FROM" -le 7 ]; then
  pause 7 "a bad rule"
  banner 7 "A bad rule is stopped" \
    "A rule that matches nearly every Windows program, standing in for a careless or manipulated draft."
  [ -n "$BAD_URL" ] || open_bad_pr
  field "pull request" "#$BAD_PR  ${D_}$BAD_URL${R_}"
  [ "$BAD_EARLY" -eq 1 ] && field "opened" "${D_}during step 5, so its tests ran while we waited on the approval${R_}"
  show_rule "$BAD_PR"
  BAD_HEAD="$(gh pr view "$BAD_PR" --repo "$REPO" --json headRefOid --jq .headRefOid 2> /dev/null)"
  BAD_EXEC="$(find_execution "$BAD_HEAD" 180)" || die "the pipeline never started for #$BAD_PR"
  rc=0; watch_run "$BAD_EXEC" done || rc=$?
  [ "$rc" -eq 1 ] || die "the bad rule was supposed to fail, but the run ended with code $rc"
  show_report "$BAD_PR"
  STATE="$(gh pr view "$BAD_PR" --repo "$REPO" --json state --jq .state 2> /dev/null)"
  [ "$STATE" = CLOSED ] || die "pull request #$BAD_PR is $STATE, expected CLOSED"
  printf '\n'
  field "pull request" "#$BAD_PR ${B_}${RED}closed automatically${R_}"
  done_step 7 "Rejected by the tests. No human was ever asked."
fi

# ------------------------------------------------------------------- recap
pause "" "recap"
if [ "$CLEAR" -eq 1 ] && [ "$TTY" -eq 1 ]; then clear; else printf '\n'; fi
printf '%s%s%s\n' "$D_" "$RULE_LINE" "$R_"
printf '  %s%sOXBLOOD%s  %srecap%s\n' "$B_" "$RED" "$R_" "$D_" "$R_"
printf '%s%s%s\n\n' "$D_" "$RULE_LINE" "$R_"
for r in "${RESULTS[@]}"; do
  IFS='|' read -r n text secs <<<"$r"
  printf '  %s%s%s  %-66s %s%s%s\n' "$B_" "$n" "$R_" "$text" "$D_" "$(clock "$secs")" "$R_"
done
printf '\n  %sDetect, draft, test, approve, ship, detect again, and reject.%s\n\n' "$B_" "$R_"
