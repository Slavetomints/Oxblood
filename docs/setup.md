# Setup

One-time steps to stand Oxblood up in a fresh AWS account and wire GitHub to it.

## Prerequisites

- AWS CLI v2 with **admin** credentials for this account (used for bootstrap only;
  everything after that runs through GitHub OIDC)
- Terraform 1.17.x
- Rust (version pinned by `rust-toolchain.toml`), `cargo-lambda`, `zig`
- Ruby 4.0 (matches the `ruby4.0` Lambda runtime; use mise/rbenv/asdf)

## 1. Bootstrap (local, once)

Creates: Terraform state bucket, artifacts bucket, AWS Budget ($10/month target,
alert at $5 actual + forecast over target), GitHub OIDC provider, the CI plan and
apply roles, and the workload permissions boundary.

```sh
cd infra/bootstrap
cp terraform.tfvars.example terraform.tfvars   # set budget_email
terraform init
terraform apply
terraform output
```

If the account already has a GitHub OIDC provider, set
`create_oidc_provider = false` in `terraform.tfvars`.

Bootstrap keeps its state locally (`infra/bootstrap/terraform.tfstate`, gitignored)
because the state bucket doesn't exist until it runs. Optionally migrate it into
the bucket afterwards by adding a backend block:

```hcl
# infra/bootstrap/backend.tf
terraform {
  backend "s3" {
    key          = "bootstrap/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}
```

```sh
terraform init -migrate-state -backend-config="bucket=$(terraform output -raw state_bucket)"
```

## 2. GitHub repository settings

### Repository variables

Settings > Secrets and variables > Actions > **Variables** (not secrets; none of
these are sensitive):

| Variable | Value |
| --- | --- |
| `AWS_REGION` | `us-east-1` |
| `AWS_PLAN_ROLE_ARN` | `terraform output -raw plan_role_arn` |
| `AWS_APPLY_ROLE_ARN` | `terraform output -raw apply_role_arn` |
| `TF_STATE_BUCKET` | `terraform output -raw state_bucket` |
| `ARTIFACTS_BUCKET` | `terraform output -raw artifacts_bucket` |

### `dev` environment (REQUIRED: both settings)

Settings > Environments > New environment `dev`:

1. **Required reviewers**: add yourself. Leave "Prevent self-review" **off**
   (solo project, otherwise nobody can approve).
2. **Deployment branches and tags**: "Selected branches and tags", add rule `main`.

Step 2 is a security control, not a nicety. When a job runs in an environment,
GitHub's OIDC token carries `sub = repo:Slavetomints@<owner id>/Oxblood@<repo id>:environment:dev`
and drops the branch. The apply role trusts exactly that subject, so
the environment's branch policy is the only thing keeping the apply role
main-only. Without it, a workflow on any branch (including drafter-created
`candidate/*` branches) could request the apply role, gated only by the
reviewer prompt.

### Branch ruleset on `main` (optional)

Skip this for a short-lived deployment; see section 4 for the trade-off. It
ends direct pushes to `main`, so set it up only once CI is known to pass.

Settings > Rules > Rulesets > New branch ruleset, target `main`:

- Restrict deletions, block force pushes
- Require a pull request before merging (0 required approvals for a solo repo;
  the rules pipeline's manual approval is the human gate for rules)
- Require status checks to pass: **`ci-ok`**
  (Phase 3 adds `oxblood/rules-pipeline`)
- No bypass actors. In particular, the drafter's GitHub App must never be a
  bypass actor.

`ci-ok` is the only required check from GitHub Actions. `ci.yml` runs on every PR
and skips jobs by path inside the workflow, so `ci-ok` always reports, including
on rules-only PRs.

### Actions settings

Settings > Actions > General:

- Workflow permissions: **Read repository contents** (workflows request extra
  scopes explicitly)
- Require approval for all outside collaborators' fork PRs

## 3. First deploy

Push to `main` (or run the `deploy` workflow manually). The flow:

1. `build`: Lambda artifacts (none until Phase 2)
2. `plan`: assumes the plan role, uploads artifacts to
   `s3://<artifacts>/<sha>/`, runs `terraform plan`
3. `apply`: waits for your approval in the `dev` environment, assumes the apply
   role, applies the saved plan

Local plan against the dev stack (with admin creds):

```sh
cd infra/envs/dev
terraform init -backend-config="bucket=<state bucket>"
terraform plan
```

## 4. After the first full deploy

Four things Terraform cannot do for you. Until they are done the Lambdas and
the pipeline exist but fail at runtime.

### GitHub tokens

Two fine-grained personal access tokens (GitHub > Settings > Developer settings),
each scoped to **only this repository**:

| Token | Repository permissions | Used by |
| --- | --- | --- |
| Drafter | Contents: read/write, Pull requests: read/write | Drafter Lambda, to push a candidate branch and open the PR |
| Pipeline | Contents: read/write, Pull requests: read/write, Commit statuses: read/write | Rules pipeline, to comment, report `oxblood/rules-pipeline`, and merge |

They are separate on purpose. Only the pipeline token can report the commit
status that the `main` ruleset requires, so a stolen drafter token can propose a
rule but cannot make it mergeable.

```sh
aws secretsmanager put-secret-value --secret-id oxblood/github-token --secret-string '<drafter token>'
aws secretsmanager put-secret-value --secret-id oxblood/github-pipeline-token --secret-string '<pipeline token>'
```

### Discord webhook

Channel settings > Integrations > Webhooks > New webhook, then:

```sh
aws secretsmanager put-secret-value --secret-id oxblood/discord-webhook --secret-string '<webhook url>'
```

### GitHub connection

Terraform creates the CodeConnections connection in `PENDING`. Authorize it once:
AWS console > Developer Tools > Settings > Connections > `oxblood-github` >
**Update pending connection**. In the popup, use **Install a new app** and
install the AWS Connector app on this repository only, then **Connect**.

Check the result at github.com/settings/installations: "AWS Connector for
GitHub" must be listed under **Installed GitHub Apps**, with this repository
selected. If it only appears under *Authorized* GitHub Apps, the connection
can still read the repository (it is public) but GitHub delivers no pull
request events, and the rules pipeline never starts. Install the app from
github.com/apps/aws-connector-for-github to fix it.

### Corpora

```sh
scripts/seed-corpora.sh "$(terraform -chdir=infra/envs/dev output -json buckets | jq -r .corpora)"
```

Downloads Windows builds from the latest official releases of about 20
open-source projects (the goodware set), generates the synthetic families, and
uploads both. Re-run it any time to refresh.

### Branch ruleset (optional, recommended for anything long-lived)

Add `oxblood/rules-pipeline` to the required status checks on `main`, next to
`ci-ok`. Do this after the pipeline has reported the status once, so GitHub
offers it in the picker.

This is what turns the two-token design into an enforced control: with the
status required, only the pipeline can make a candidate mergeable. It also ends
direct pushes to `main`, so every change then needs a pull request that passes
CI. The current deployment leaves it off; see "Known gaps" in the README.

## Operating notes

- **Updating the pipeline cancels runs in flight.** Any deploy that changes the
  CodePipeline definition cancels executions that are running or waiting for
  approval. Do not deploy while a rule is waiting for review. To re-run a
  cancelled candidate, push an empty commit to its branch.
- **A sample is drafted once.** The drafter skips a sample whose
  `candidate/<hash>` branch exists. Delete the branch to draft it again.
- **Stream subscriptions start at the latest record.** Results written before a
  Lambda's event source mapping is enabled are never delivered to it.
- **Bedrock model access.** The drafter defaults to Claude Sonnet 4.6. Check
  that the account can invoke the model in `drafter_model_id` before deploying.

## 5. Try it

Follow [demo.md](demo.md). It walks the whole loop: a known threat matching, an
unknown sample being drafted, tested, approved, and shipped, a second variant
being caught by the new rule, and a deliberately bad rule being rejected.
