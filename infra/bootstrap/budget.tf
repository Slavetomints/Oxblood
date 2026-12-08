# Account-level cost guardrail. Lives in bootstrap so it keeps watching
# while the dev stack is destroyed and redeployed.
resource "aws_budgets_budget" "monthly" {
  name         = "oxblood-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.budget_monthly_limit_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  # Early warning: actual spend crosses the alert amount.
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = var.budget_alert_usd
    threshold_type             = "ABSOLUTE_VALUE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.budget_email]
  }

  # Forecast says we will blow the monthly target.
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.budget_email]
  }
}
