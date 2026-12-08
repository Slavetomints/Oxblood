# Bootstrap state lives in the bucket bootstrap itself creates. The first
# apply ran with local state; it was migrated here afterwards with:
#   terraform init -migrate-state -backend-config="bucket=<state bucket>"
terraform {
  backend "s3" {
    key          = "bootstrap/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}
