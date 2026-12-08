# Cost

Target: under $10 a month. A budget alert emails at $5 actual spend and again
if the forecast passes $10.

The figures below are estimates from public list prices for `us-east-1`. They
are not measured: at the time of writing the system had run for one day. Check
real spend in Cost Explorer, filtered by the tag `project = oxblood`.

## What costs money when nothing is happening

| Item | Monthly | Note |
| --- | --- | --- |
| Secrets Manager, 3 secrets | $1.20 | $0.40 per secret. The only real fixed cost |
| S3 storage, about 0.75 GB | $0.02 | Almost all of it is the goodware corpus |
| DynamoDB storage and backups | under $0.01 | A few kilobytes per result |
| CloudWatch log storage | under $0.05 | 14 to 30 day retention |
| VPC, subnets, gateway endpoints | $0.00 | Gateway endpoints are free |
| Lambda, CodePipeline, CodeBuild | $0.00 | Pay per use only |
| **Idle total** | **about $1.30** | |

## What each sample costs

One upload that nothing matches, taken all the way to a shipped rule:

| Step | Cost | Basis |
| --- | --- | --- |
| Analyzer | under $0.0001 | About 100 ms at 1 GB on arm64 |
| DynamoDB write and stream reads | under $0.0001 | One item |
| Drafter Lambda | about $0.0001 | About 15 s at 256 MB, mostly waiting on Bedrock |
| Bedrock, Claude Sonnet 4.6 | about $0.02 | Roughly 2,500 tokens in, 700 out |
| CodeBuild, test stage | about $0.01 | About 1 minute on the small instance |
| CodeBuild, deploy stage | about $0.005 | Under 1 minute |
| CodePipeline V2 | about $0.005 | Billed per action minute |
| Notifier | under $0.0001 | A few short invocations |
| **Per drafted rule** | **about $0.04** | Bedrock is half of it |

A sample that matches an existing rule stops after the first two rows and costs
a small fraction of a cent.

CodeBuild and CodePipeline each include 100 free minutes a month, which covers
roughly the first 50 rules.

## Example months

| Usage | Estimate |
| --- | --- |
| Idle | $1.30 |
| 100 samples, 20 of them new | about $2 |
| 1,000 samples, 100 of them new | about $6 |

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
  one pipeline run. 500 new files in a month is about $20. Reserved concurrency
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
