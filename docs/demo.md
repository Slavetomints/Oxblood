# Demo script

A walk through the whole loop in about ten minutes. Every command is copy and
paste. Expected results are listed so you can tell quickly if something is off.

## The one-command version

```sh
aws login
cd ~/repos/Oxblood && git pull origin main
scripts/demo.sh
```

`scripts/demo.sh` runs all seven steps below in order. It pauses before each
step until you press Enter, waits for each stage, and stops with a clear
message if something is off. The only thing it leaves to you is the approval
click in step 5. It defaults to `copperjackal` variants 07 and 08; see
`scripts/demo.sh --help` for `--family`, `--a`, `--b`, and `--from STEP` (to
resume after a problem).

The rest of this page is the same demo by hand, and what to say at each step.

## Before you start

Do these a few minutes ahead, not in front of the audience.

```sh
aws login                                  # credentials are temporary
gh auth status                             # must be logged in
cd ~/repos/Oxblood && git pull origin main
```

Open three browser tabs:

- Pull requests: `https://github.com/Slavetomints/Oxblood/pulls`
- Pipeline: `https://us-east-1.console.aws.amazon.com/codesuite/codepipeline/pipelines/oxblood-rules/view?region=us-east-1`
- The Discord channel

Set up the shell. `result` prints the newest scan result for an object key.

```sh
export AWS_REGION=us-east-1
ACCT="$(aws sts get-caller-identity --query Account --output text)"
SAMPLES="oxblood-samples-$ACCT-us-east-1"
RULESETS="oxblood-rulesets-$ACCT-us-east-1"

result() {
  aws dynamodb scan --table-name oxblood-results \
    --filter-expression "s3_key = :k" \
    --expression-attribute-values "{\":k\":{\"S\":\"$1\"}}" --output json |
    jq -c '.Items | sort_by(.sk.S) | last
           | {status: .status.S, matches: [.matches.L[]?.S], ruleset: .ruleset_version.S[0:8]}'
}

# Fresh synthetic samples. Harmless: see crates/testbed.
rm -rf /tmp/oxblood-demo
cargo run -q -p oxblood-testbed -- /tmp/oxblood-demo --variants 12 --eicar
```

**Pick a family and two variant numbers nobody has uploaded before.** A sample
is only drafted once, and once a family's rule is live every variant matches
it. `ashenmoth`, `velvetheron`, `ironwren` and `saltmantis` already have live
rules. Use `copperjackal`. Every other family is unused, so any of them works
for practice or as a backup (`ls /tmp/oxblood-demo` lists them all):

```sh
FAMILY=copperjackal; A=07; B=08
```

**Do not push to `main` during the demo.** A deploy that touches the pipeline
cancels any run waiting for approval.

## 1. A known threat is caught (30 seconds)

```sh
aws s3 cp /tmp/oxblood-demo/eicar.com "s3://$SAMPLES/eicar-demo.com"
sleep 5; result eicar-demo.com
```

Expected: `{"status":"MATCHED","matches":["OxbloodEicarTestFile"],...}` and a
"Rule match" message in Discord.

Say: the analyzer ran inside a VPC with no internet route, parsed the file
without executing it, and scanned it with YARA-X.

## 2. An unknown sample has no rule (30 seconds)

```sh
aws s3 cp "/tmp/oxblood-demo/$FAMILY-$A.exe" "s3://$SAMPLES/"
sleep 5; result "$FAMILY-$A.exe"
```

Expected: `{"status":"UNMATCHED","matches":[],...}`.

## 3. The system drafts a rule (about 30 seconds)

Switch to the pull requests tab and refresh. Within about 20 seconds a pull
request titled `Candidate rule for <hash>` appears, labelled `ai-generated`.

Open it and show:

- The rule file under `rules/candidates/`.
- The rationale, marked as untrusted model output.
- That the model was given extracted features, never the file.

## 4. The gauntlet runs (about 1 minute)

Switch to the pipeline tab. `Validate-and-Test` is running. Discord shows
"started testing a candidate rule".

When it finishes, refresh the pull request. A comment holds the test report:
ten checks, including `0 of 272 goodware files` and
`matches the sample it was drafted from`.

## 5. A human decides (30 seconds)

Discord shows "Approval needed" with a link. In the pipeline tab, click
**Review** on the `Approve` stage, add a comment, and approve.

The `Deploy` stage merges the pull request and publishes the ruleset. Discord
shows "shipped a new ruleset". Show the two versions:

```sh
aws s3api list-object-versions --bucket "$RULESETS" --prefix ruleset.yar \
  --query 'Versions[].[LastModified,IsLatest]' --output text | head -3
```

## 6. The loop closes (30 seconds)

Upload a different build of the same family. Its hash is new.

```sh
aws s3 cp "/tmp/oxblood-demo/$FAMILY-$B.exe" "s3://$SAMPLES/"
sleep 5; result "$FAMILY-$B.exe"
```

Expected: `{"status":"MATCHED","matches":["Candidate..."],"ruleset":"<new version>"}`.

Say: this file was never seen before. It was caught by a rule that did not
exist five minutes ago, and no code was deployed in between.

## 7. A bad rule is stopped (about 90 seconds)

```sh
scripts/demo-bad-rule.sh
```

This opens a candidate pull request whose rule matches the DOS stub message
found in nearly every Windows program. Open the link it prints.

Expected, with nobody touching anything:

- The pipeline runs and `Validate-and-Test` fails.
- The report comment shows `false positives | Fail | 271 goodware hits`.
- The `oxblood/rules-pipeline` status is red.
- The pull request is closed. No approval was ever requested.

Say: the model is treated as an untrusted author. A bad rule, whether careless
or the result of a prompt injection hidden in a sample, is stopped by tests
before a human is even asked.

## If something goes wrong

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `Your session has expired` | Temporary credentials ran out | `aws login` |
| No pull request after a minute | That exact file was drafted before | Use a different variant number |
| `result` shows `MATCHED` in step 2 | The family already has a live rule | Use the other family |
| Pipeline does not start | GitHub is not delivering events | Check the AWS Connector app is *installed* (docs/setup.md section 4) |
| Approval disappeared | Something updated the pipeline | Push an empty commit to the candidate branch to re-run |

Logs, if you need them:

```sh
aws logs tail /aws/lambda/oxblood-analyzer --since 10m
aws logs tail /aws/lambda/oxblood-drafter --since 10m
aws logs tail /aws/codebuild/oxblood-rules-check --since 10m
```

## Resetting between runs

Nothing needs resetting as long as you use new variant numbers. To remove a
family's rule and start it from scratch, delete its file under
`rules/candidates/` on `main`, then let the next approved rule republish the
ruleset.
