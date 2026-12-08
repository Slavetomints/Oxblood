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

> **Status: deployed and working end to end.** Every component below runs in
> AWS. The full loop has been exercised with a real run: upload, draft, pull
> request, gauntlet, human approval, merge, new ruleset, and a never-seen variant
> of the same family coming back `MATCHED`. See [Roadmap](#roadmap) and
> [Known gaps](#known-gaps).

---

## How it works

```mermaid
flowchart LR
    analyst([Analyst]) -->|upload| samples[(S3<br/>samples)]
    samples -->|ObjectCreated| analyzer

    subgraph vpc [Isolated VPC: no NAT, no internet]
        analyzer[Analyzer<br/>Rust Lambda<br/>features + YARA-X]
    end

    rulesets[(S3<br/>ruleset<br/>versioned)] -->|load, reload on change| analyzer
    analyzer -->|result| ddb[(DynamoDB<br/>results)]

    ddb -->|stream: UNMATCHED| drafter[Drafter<br/>Ruby Lambda]
    drafter -->|features only| bedrock{{Amazon Bedrock<br/>Claude}}
    bedrock -->|rule + rationale| drafter
    drafter -->|branch + PR<br/>label: ai-generated| gh[(GitHub<br/>candidate/sha)]

    gh -->|PR webhook| pipeline

    subgraph pipeline [CodePipeline V2: rules]
        direction TB
        gauntlet[Validate and Test<br/>safety gate, TP, FP,<br/>specificity, perf] --> approve[Manual approval] --> deploy[Deploy<br/>merge PR + publish ruleset]
    end

    corpora[(S3<br/>goodware +<br/>synthetic corpora)] -->|test data| pipeline
    deploy -->|new version| rulesets

    ddb -->|stream: MATCHED| notifier[Notifier<br/>Ruby Lambda]
    pipeline -.->|EventBridge state changes| notifier
    notifier --> discord([Discord])
```

1. **Analyze.** An S3 upload triggers the Rust analyzer. It extracts static
   features (hashes, size, strings, imports, sections, per-section entropy, PE
   metadata), scans with YARA-X, and writes a `MATCHED`, `UNMATCHED`,
   `MALFORMED`, or `TOO_LARGE` result to DynamoDB. Oversized files are recorded
   without being downloaded, and a broken PE is recorded, not crashed on.
2. **Draft.** A DynamoDB Stream with a Lambda event filter on
   `status = UNMATCHED` wakes the Ruby drafter. It sends the features to
   Bedrock (Converse API), which must answer through a tool call, so the rule
   and a plain-English rationale arrive as structured fields. Sample strings
   are framed as untrusted data, because a sample can carry a prompt injection.
3. **Propose.** The drafter commits the rule to `candidate/<short-sha256>` and
   opens a PR labeled `ai-generated` with the rationale. A sample is drafted
   once: if its branch already exists, the drafter does nothing.
4. **Gauntlet.** The PR's webhook starts the CodePipeline rules pipeline:

   | Stage | What runs | Fails on |
   | --- | --- | --- |
   | Validate and Test | Safety gate: compile alone and with the live set, single rule, no `include`, allowlisted modules, required metadata, no unbounded regex. Then tests against the corpora | Any gate failure, any goodware hit, or missing the sample it was drafted from. Overly broad or slow rules warn |
   | Approve | CodePipeline manual approval | A human says no |
   | Deploy | Report the `oxblood/rules-pipeline` status, merge the PR, rebuild the ruleset from `main`, upload it as a new S3 version | A ruleset that does not compile |

   Both build stages run `crates/harness`, which links the same `yara-x`
   version as the analyzer. The test report goes to S3 and DynamoDB and is
   posted as a PR comment. A rule that fails the gauntlet gets its PR closed
   with the report attached.
5. **Notify.** Pipeline state changes (EventBridge) and `MATCHED` results
   (stream filter) go to a notifier that posts to Discord, with links to the PR
   and the approval page.
6. **Close the loop.** Before each scan the analyzer checks whether the ruleset
   object has a new version and reloads it if so, so an approved rule applies
   to the very next sample.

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
- **Separation of credentials.** Only the pipeline's Deploy role can write the
  ruleset bucket, and that is enforced in IAM. The drafter and the pipeline
  hold different GitHub tokens, and only the pipeline's can report the
  `oxblood/rules-pipeline` commit status. With that status required on `main`,
  a compromised drafter can propose a rule but can't ship one (see
  [Known gaps](#known-gaps)).
- **Pull requests don't control the pipeline.** Buildspecs are embedded into
  the CodeBuild projects by Terraform, so the copy in a candidate branch never
  runs, and no script from the checked-out source is executed.
- **No long-lived AWS keys.** GitHub Actions authenticates with OIDC:
  - The *plan* role trusts only `refs/heads/main`. It is read-only, with sample
    objects, scan results, and secret values carved out.
  - The *apply* role trusts only the reviewer-gated `dev` environment. It can
    create IAM roles only under `/oxblood/workload/` and only with a
    permissions boundary attached, so even it can't mint itself admin.
- **Least privilege per function**, with each role capped by that boundary.
- **Secrets in Secrets Manager** (Discord webhook, two GitHub tokens). Terraform
  creates the containers; values are set out-of-band and CI is denied reading
  them.
- **Supply chain.** Every third-party GitHub Action is pinned to a commit SHA.
  Scanner binaries are checksum-pinned. Dependabot keeps the pins current.
  `cargo deny`, `bundler-audit`, gitleaks, and Trivy run on every PR.

[docs/threat-model.md](docs/threat-model.md) covers untrusted samples, prompt
injection via sample strings, a compromised drafter, and leaked webhooks in
depth.

## No live malware

There is no real malware anywhere in this project, including the test corpora.

- **Malicious-side samples** are EICAR (generated at run time, never
  committed) and synthetic PE "families" built by `crates/testbed`. Each is a
  structurally valid PE whose entire code section is `xor eax, eax; ret`,
  carrying fake marker strings, a fake config blob, an import table, and fake
  C2 hosts under the reserved `.invalid` TLD.
- **Goodware** is about 270 Windows binaries from the latest official releases
  of 20 open-source projects, fetched by `scripts/seed-corpora.sh`, which
  records the source release and SHA-256 of every file.
- **No binaries in git.** Both corpora live in a private S3 bucket.

## Tech stack

| Layer | Choice |
| --- | --- |
| Analyzer | Rust, `cargo-lambda`, arm64 (Graviton), `yara-x`, `goblin`, `aws-sdk-*` |
| Rule test harness | Rust (`crates/harness`), built for the CodeBuild image and fetched from the artifacts bucket |
| Drafter, notifier | Ruby 4.0 (`ruby4.0` Lambda runtime), `aws-sdk-bedrockruntime` Converse API, RSpec, RuboCop |
| Rules | YARA-X everywhere: the analyzer and the harness share one `Cargo.lock`, so a rule behaves the same in test and in production |
| LLM | Amazon Bedrock, Claude Sonnet 4.6 through a cross-region inference profile. The model ID is a Terraform variable |
| Infra | Terraform 1.17, AWS provider 6.x, S3 backend with native lockfiles |
| Rules CI/CD | CodePipeline V2 (GitHub via CodeConnections), CodeBuild |
| App CI/CD | GitHub Actions: Trivy, tflint, gitleaks, cargo-deny, bundler-audit |

## Cost

Target: **under $10/month**, with an AWS Budgets alert at $5. Everything is
serverless and pay-per-use. There is deliberately no NAT gateway (~$32/month)
and no interface endpoints (~$7/month each per AZ). The per-service estimate
is in [docs/cost.md](docs/cost.md).

## Repository layout

```
oxblood/
├── crates/
│   ├── analyzer/        # Rust Lambda: features + YARA-X scan
│   ├── features/        # static feature extraction (hashes, strings, PE)
│   ├── harness/         # rule gauntlet used by the pipeline
│   └── testbed/         # harmless synthetic PE families
├── lambdas/
│   ├── drafter/         # Ruby: Bedrock -> pull request
│   └── notifier/        # Ruby: Discord
├── rules/
│   ├── live/            # hand-written rules
│   └── candidates/      # AI-drafted rules, merged by the pipeline
├── buildspecs/          # CodeBuild check and deploy stages
├── infra/
│   ├── bootstrap/       # state + artifacts buckets, budget, GitHub OIDC roles
│   ├── modules/         # analyzer, drafter, notifier, rules-pipeline, network, storage, ...
│   └── envs/dev/
├── scripts/             # build-artifacts.sh, seed-corpora.sh
├── .github/             # ci.yml, deploy.yml, dependabot.yml
└── docs/                # setup, demo, threat model, cost
```

## Getting started

See **[docs/setup.md](docs/setup.md)**. Short version:

1. `terraform apply` in `infra/bootstrap` with admin creds (one time).
2. Set five repo variables and create the `dev` environment, with a required
   reviewer **and** deployment branches restricted to `main`.
3. Push to `main`, then approve the `apply` job.
4. Store two GitHub tokens and the Discord webhook in Secrets Manager,
   authorize the GitHub connection, and seed the corpora.

Then follow **[docs/demo.md](docs/demo.md)** to watch it work.

## Roadmap

| Phase | Scope | Status |
| --- | --- | --- |
| 0 | Discovery and plan review | Done |
| 1 | Repo scaffold, bootstrap, network, storage, budget, OIDC, CI/deploy workflows | Deployed |
| 2 | Analyzer + testbed: feature extraction, YARA-X scanning, ruleset reload, synthetic families | Deployed |
| 3 | Rules pipeline: harness, buildspecs, CodePipeline V2, approval, deploy | Deployed |
| 4 | Drafter: Bedrock prompt, injection-resistant framing, PR creation, one draft per sample | Deployed |
| 5 | Notifier: pipeline + match events to Discord | Deployed |
| 6 | Docs + demo: setup, demo script, threat model, cost | Done |

## Known gaps

Things the design calls for that this deployment does not do yet.

- **The `main` branch ruleset is not enabled.** The mechanism is built (separate
  tokens, and the pipeline reports `oxblood/rules-pipeline`), but GitHub is not
  yet told to require that status. Until it is, the drafter's token could merge
  a pull request directly. Enabling it is one step in `docs/setup.md`.
- **A manually rejected rule leaves its PR open.** A rule that fails the tests
  gets its PR closed automatically; a rule a human rejects at the approval step
  does not.
- **No overlap test.** The harness does not yet check whether a candidate
  duplicates what a live rule already catches.
- **Wide strings are not labelled.** The features do not tell the model which
  strings are UTF-16, so it sometimes marks one `ascii`. Rules still pass
  because they require several strings, not all.
- **Only PE files get structured features.** Other formats get hashes, entropy,
  and strings.

## Context

Built as the final project for CNIT 371 (AWS Cloud Computing), and built to the
standard of a real security tool.

## License

[MIT](LICENSE)
