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

### Branch ruleset on `main`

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
