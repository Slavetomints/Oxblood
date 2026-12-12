# Cost

Target: under $10 a month. A budget alert emails at $5 actual spend and again
if the forecast passes $10.

The tables below started as estimates from public list prices for `us-east-1`
and have been corrected against measured spend where it exists. The measured
section that follows is the ground truth.

## Measured, 2026-12-08 to 2026-12-09

From Cost Explorer, gross usage with credits excluded, cross-checked against
CloudWatch metrics and the pipeline's execution history. The last day was
still partial when this was pulled.

Activity in the window: 34 analyzer invocations, 10 drafter invocations (10
Bedrock calls), 144 notifier invocations, 20 pipeline executions (7
succeeded, 11 failed, which includes the deliberately bad demo candidates, 2
cancelled), and 26 CodeBuild builds (19 test, 7 deploy).

| Item | Cost | Usage |
| --- | --- | --- |
| Bedrock, Claude Sonnet 4.6 | $0.125 | 18,500 tokens in, 4,600 out, over 10 drafts |
| Secrets Manager, 3 secrets | $0.056 | Prorated from $0.40 each per month |
| S3 requests | $0.010 | See the breakdown below |
| Secrets Manager API calls | under $0.001 | 75 calls |
| CodeBuild | $0.00 | 20 minutes, inside the free tier |
| CodePipeline V2 | $0.00 | 47 action minutes, inside the free tier |
| Lambda | $0.00 | 52 GB-seconds, inside the free tier |
| DynamoDB, KMS, CloudWatch, flow log delivery, data transfer | $0.00 | Inside the free tier or rounding to zero |
| **Total** | **$0.19** | Fully covered by account credits, so the bill was $0 |

Where the S3 requests come from:

| Source | Requests | Note |
| --- | --- | --- |
| Corpus download in each test build | about 5,100 GETs | 284 corpus objects times 19 test builds. Scales with pipeline runs, not time |
| VPC flow log delivery | about 650 PUTs a day | The only S3 request cost that accrues while idle |
| First deploy and corpus seeding | about 1,000 PUTs and uploads | One-off |
| Terraform and console bucket reads | a few hundred | Policy, lifecycle and encryption reads on plan and apply |

What the measurement changed:

- **Drafts are cheaper than estimated.** About 1,850 tokens in and 460 out per
  draft, so about $0.0125 each rather than $0.02.
- **Bedrock was billed about 10% above the list price used for the
  estimates:** $3.30 per million input tokens and $16.50 per million output.
- **CodePipeline's free tier runs out before CodeBuild's.** An execution
  averaged about 2.4 action minutes, so the 100 free minutes cover about 40
  executions a month, not 50. A CodeBuild build averaged about 0.8 minutes.
- **Flow logs cost about $0.10 a month in PUTs**, which the estimates left out.

Two things to know before relying on the figures in AWS:

- **The `project` tag is not yet activated as a cost allocation tag**, so
  filtering Cost Explorer by `project = oxblood` returns nothing. Activate it
  in Billing, under Cost allocation tags. Activation only applies from that
  point on.
- **The budget counts credits** (`IncludeCredit` is true). While credits last,
  actual spend reads $0 and the $5 alert cannot fire. Set `include_credit =
  false` in the budget's `cost_types` to make the budget track usage.

## What costs money when nothing is happening

| Item | Monthly | Note |
| --- | --- | --- |
| Secrets Manager, 3 secrets | $1.20 | $0.40 per secret. The only real fixed cost |
| S3 storage, about 0.75 GB | $0.02 | Almost all of it is the goodware corpus |
| VPC flow log delivery to S3 | about $0.10 | Measured at about 650 PUTs a day |
| DynamoDB storage and backups | under $0.01 | A few kilobytes per result |
| CloudWatch log storage | under $0.05 | 14 to 30 day retention |
| VPC, subnets, gateway endpoints | $0.00 | Gateway endpoints are free |
| Lambda, CodePipeline, CodeBuild | $0.00 | Pay per use only |
| **Idle total** | **about $1.40** | |

## What each sample costs

One upload that nothing matches, taken all the way to a shipped rule:

| Step | Cost | Basis |
| --- | --- | --- |
| Analyzer | under $0.0001 | About 100 ms at 1 GB on arm64 |
| DynamoDB write and stream reads | under $0.0001 | One item |
| Drafter Lambda | about $0.0001 | About 15 s at 256 MB, mostly waiting on Bedrock |
| Bedrock, Claude Sonnet 4.6 | about $0.0125 | Measured: about 1,850 tokens in, 460 out |
| CodeBuild, test and deploy | about $0.008 | Measured: about 0.8 minutes per build on the small instance |
| CodePipeline V2 | about $0.005 | Measured: about 2.4 action minutes at $0.002 each |
| S3 corpus download | about $0.0001 | 284 GETs per test build |
| Notifier | under $0.0001 | A few short invocations |
| **Per drafted rule** | **about $0.025** | After the free tiers run out |

A sample that matches an existing rule stops after the first two rows and costs
a small fraction of a cent.

CodeBuild and CodePipeline each include 100 free minutes a month. CodePipeline
runs out first, after about 40 pipeline executions. Until then a drafted rule costs
only its Bedrock call, about $0.0125.

## Example months

| Usage | Estimate |
| --- | --- |
| Idle | $1.40 |
| 100 samples, 20 of them new | about $1.65 |
| 1,000 samples, 100 of them new | about $4 |

## Decisions that kept it cheap

| Decision | Avoided |
| --- | --- |
| No NAT gateway. The analyzer reaches S3 and DynamoDB through free gateway endpoints | About $32 a month, plus data charges |
| No interface endpoints. Lambda ships logs outside the function's network path | About $7 a month each, per zone |
| DynamoDB's default encryption key and SSE-S3 on buckets | $1 a month per customer-managed key |
| On-demand DynamoDB | Paying for idle capacity |
| Flow logs to S3, not CloudWatch | Log ingestion charges |
| arm64 Lambdas | About 20% on compute |
| Lifecycle rules: samples 14 days, artifacts 30, pipeline artifacts 7 | Storage that grows forever |

The first two are security decisions as much as cost ones: having no route to
the internet is the point.

## What would push it over

- **A flood of unique samples.** Every unmatched file is one Bedrock call and
  one pipeline run. 500 new files in a month is about $13. Reserved concurrency
  on the drafter, or a daily cap, would bound it.
- **A larger model.** The model ID is a Terraform variable. A more expensive
  model raises the largest line item directly.
- **A much bigger goodware corpus.** Storage stays cheap, but every test run
  downloads it, which lengthens the build.

## Tearing it down

Empty the pipeline first so nothing is mid-run, then:

```sh
cd infra/envs/dev
terraform init -backend-config="bucket=<state bucket>"
terraform destroy -var artifacts_bucket=<artifacts bucket> -var artifact_version=none

cd ../../bootstrap
terraform destroy
```

Bootstrap goes last because it holds the state bucket for the dev stack. Its
own state bucket has `force_destroy` off, so empty that bucket by hand before
the final destroy. Also delete the two GitHub tokens, the Discord webhook, and
uninstall the AWS Connector app.
