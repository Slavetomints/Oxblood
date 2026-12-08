# Oxblood

**AI-assisted detection engineering pipeline on AWS.**

Drop a suspicious file in S3. Oxblood statically analyzes it and scans it with
[YARA-X](https://github.com/VirusTotal/yara-x) against a live ruleset. If nothing
matches, Amazon Bedrock drafts a candidate YARA rule from the extracted features,
opens a pull request, and a CodePipeline gauntlet validates it, tests it against
goodware, waits for a human, and ships it. The next scan uses the new rule, which
closes the loop.

Samples are **never executed**, and the LLM **never sees sample bytes**, only
extracted features.

> **Status: Phase 1 of 6 (foundation).** Infra, CI, and deploy plumbing are
> built. The analyzer, drafter, notifier, and rules pipeline described below are
> the design and are not implemented yet. See [Roadmap](#roadmap).

---

## How it works

```mermaid
flowchart LR
    analyst([Analyst]) -->|upload| samples[(S3<br/>samples)]
    samples -->|ObjectCreated| analyzer

    subgraph vpc [Isolated VPC: no NAT, no internet]
        analyzer[Analyzer<br/>Rust Lambda<br/>features + YARA-X]
    end

    rulesets[(S3<br/>compiled rulesets<br/>versioned)] -->|load| analyzer
    analyzer -->|result| ddb[(DynamoDB<br/>results)]

    ddb -->|stream: UNMATCHED| drafter[Drafter<br/>Ruby Lambda]
    drafter -->|features only| bedrock{{Amazon Bedrock<br/>Claude}}
    bedrock -->|rule + rationale| drafter
    drafter -->|branch + PR<br/>label: ai-generated| gh[(GitHub<br/>candidate/sha)]

    gh -->|PR event| pipeline

    subgraph pipeline [CodePipeline V2: rules]
        direction TB
        validate[Validate<br/>compile, YARlint, safety gate] --> test[Test<br/>TP, FP, specificity, perf]
        test --> approve[Manual approval] --> deploy[Deploy<br/>compile + serialize + merge]
    end

    deploy -->|new version| rulesets

    ddb -->|stream: MATCHED| notifier[Notifier<br/>Ruby Lambda]
    pipeline -.->|EventBridge state changes| notifier
    notifier --> discord([Discord])
```

1. **Analyze.** An S3 upload triggers the Rust analyzer. It extracts static
   features (hashes, size, strings, imports, sections, per-section entropy, PE
   metadata), scans with YARA-X, and writes a `MATCHED`, `UNMATCHED`, or
   `MALFORMED` result to DynamoDB. Oversized and non-PE files are recorded, not
   crashed on.
2. **Draft.** A DynamoDB Stream with a Lambda event filter on
   `status = UNMATCHED` wakes the Ruby drafter. It sends the features to
   Bedrock (Converse API), which returns a candidate rule plus a plain-English
   rationale. Sample strings are framed as untrusted data, because a sample can
   carry a prompt injection.
3. **Propose.** The drafter commits the rule to `candidate/<short-sha256>` and
   opens a PR labeled `ai-generated` with the rationale. Its GitHub credential
   can open PRs but cannot push to or merge into `main`.
4. **Gauntlet.** The PR triggers the CodePipeline rules pipeline:

   | Stage | What runs | Fails on |
   | --- | --- | --- |
   | Validate | `yr` compile (alone + with live set), YARlint, safety gate | Compile errors, name collisions, missing metadata, `include`, non-allowlisted modules, unbounded regex |
   | Test | True positive, false positive, specificity, overlap, performance | Any goodware hit (hard fail). Others warn |
   | Approve | CodePipeline manual approval | A human says no |
   | Deploy | Compile + serialize full ruleset, upload new S3 version, merge PR | |

   The test report goes to S3 and DynamoDB, and is posted as a PR comment.
   Rejected or failed rules get their PR closed with the report attached.
5. **Notify.** Pipeline state changes (EventBridge) and `MATCHED` results
   (stream filter) go to a notifier that posts to Discord, with links to the PR
   and the approval page.
6. **Close the loop.** The analyzer picks up the new ruleset version on its next
   cold start.

## Security design

This tool handles hostile input by design, so the architecture assumes every
sample, and every LLM output derived from one, is adversarial.

- **No execution, no egress.** The analyzer only parses files. It runs in
  private subnets with no internet gateway or NAT. Its only routes are free S3
  and DynamoDB gateway endpoints, whose policies allow **same-account resources
  only**, so a parser exploit can't exfiltrate to an attacker's bucket. Its
  security group allows HTTPS out to those two endpoints and nothing else.
- **The LLM is an untrusted author.** Bedrock sees features, never bytes. Its
  output is code from an untrusted source: it goes through a safety gate (no
  `include`, allowlisted modules only, regex limits), a goodware false-positive
  test, and a human before it can reach production.
- **Separation of credentials.** The drafter can open PRs. Only the pipeline's
  Deploy stage can merge PRs or write to the ruleset bucket. A compromised
  drafter can propose a rule but can't ship one.
- **No long-lived AWS keys.** GitHub Actions authenticates with OIDC:
  - The *plan* role trusts only `refs/heads/main`. It is read-only, with sample
    objects, scan results, and secret values carved out.
  - The *apply* role trusts only the reviewer-gated `dev` environment. It can
    create IAM roles only under `/oxblood/workload/` and only with a
    permissions boundary attached, so even it can't mint itself admin.
- **Least privilege per function**, with each role capped by that boundary.
- **Secrets in Secrets Manager** (Discord webhook, GitHub App credential). Never
  in code, tfvars, or CI.
- **Supply chain.** Every third-party GitHub Action is pinned to a commit SHA.
  Scanner binaries are checksum-pinned. Dependabot keeps the pins current.
  `cargo deny`, `bundler-audit`, gitleaks, and Trivy run on every PR.

`docs/threat-model.md` (Phase 6) covers untrusted samples, prompt injection via
sample strings, a compromised drafter, and leaked webhooks in depth.

## No live malware

There is no real malware anywhere in this project, including the test corpora.

- **Malicious-side samples** are EICAR (generated at test time, never
  committed) and synthetic PE "families" built by `crates/testbed`. These are
  tiny Windows programs that do nothing, carrying fake marker strings, fake
  config blobs, and fake C2 domains under `.invalid`.
- **Goodware** is 50 to 100 open-source Windows binaries fetched from official
  release URLs by a script that records checksums.
- **No binaries in git.** Both corpora live in a private S3 bucket.

## Tech stack

| Layer | Choice |
| --- | --- |
| Analyzer | Rust, `cargo-lambda`, arm64 (Graviton), `yara-x`, `goblin`, `aws-sdk-*` |
| Drafter, notifier, test harness | Ruby 4.0 (`ruby4.0` Lambda runtime), `aws-sdk-bedrockruntime` Converse API, RSpec, RuboCop |
| Rules | YARA-X everywhere (`yara-x` crate + `yr` CLI, same pinned version), [YARlint](https://crates.io/crates/yarlint) |
| LLM | Amazon Bedrock, Claude (model ID is a Terraform variable, so Haiku vs Sonnet FP rates can be compared) |
| Infra | Terraform 1.17, AWS provider 6.x, S3 backend with native lockfiles |
| Rules CI/CD | CodePipeline V2 (GitHub via CodeConnections), CodeBuild |
| App CI/CD | GitHub Actions: Trivy, tflint, gitleaks, cargo-deny, bundler-audit |

## Cost

Target: **under $10/month**, with an AWS Budgets alert at $5. Everything is
serverless and pay-per-use. There is deliberately no NAT gateway (~$32/month)
and no interface endpoints (~$7/month each per AZ). The full per-service
estimate lands in `docs/cost.md` (Phase 6).

## Repository layout

```
oxblood/
├── crates/
│   ├── analyzer/        # Rust Lambda (Phase 2)
│   ├── features/        # shared feature extraction (scaffold only for now)
│   └── testbed/         # harmless synthetic PE families (Phase 2)
├── lambdas/
│   ├── drafter/         # Ruby, Bedrock -> PR (Phase 4)
│   └── notifier/        # Ruby, Discord (Phase 5)
├── harness/             # Ruby rule test harness for CodeBuild (Phase 3)
├── rules/
│   ├── live/            # approved rules, source of truth
│   └── candidates/      # AI-drafted rules on candidate/* branches
├── buildspecs/          # CodeBuild validate/test/deploy (Phase 3)
├── infra/
│   ├── bootstrap/       # state + artifacts buckets, budget, GitHub OIDC roles
│   ├── modules/         # secure-bucket, network, storage, ci-oidc, ...
│   └── envs/dev/
├── scripts/             # build-artifacts.sh (shared by local + CI)
├── .github/             # ci.yml, deploy.yml, dependabot.yml
└── docs/
```

## Getting started

See **[docs/setup.md](docs/setup.md)**. Short version:

1. `terraform apply` in `infra/bootstrap` with admin creds (one time).
2. Set five repo variables and create the `dev` environment, with a required
   reviewer **and** deployment branches restricted to `main`.
3. Add a ruleset on `main` requiring the `ci-ok` check.
4. Merge to `main`, then approve the `apply` job.

## Roadmap

| Phase | Scope | Status |
| --- | --- | --- |
| 0 | Discovery and plan review | Done |
| 1 | Repo scaffold, bootstrap, network, storage, budget, OIDC, CI/deploy workflows | **Built, not yet deployed** |
| 2 | Analyzer + testbed: feature extraction, YARA-X scanning, ruleset loading, synthetic families | Planned |
| 3 | Rules pipeline: Ruby harness, buildspecs, CodePipeline V2, approval, deploy | Planned |
| 4 | Drafter: Bedrock prompt design, injection-resistant framing, PR creation, retry limits | Planned |
| 5 | Notifier: pipeline + match events to Discord | Planned |
| 6 | Docs + demo: architecture, ADRs, threat model, cost, demo script | Planned |

## Context

Built as the final project for CNIT 371 (AWS Cloud Computing), and built to the
standard of a real security tool.

## License

[MIT](LICENSE)
