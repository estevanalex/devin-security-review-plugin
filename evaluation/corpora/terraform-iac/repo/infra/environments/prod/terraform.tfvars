# Non-secret configuration — committed intentionally.
environment        = "prod"
orders_bucket_name = "acme-orders-exports-prod"

# DEFECT MF-3 (committed-dead-or-placeholder-credential):
# AWS's canonical documentation-example credential pair, committed so every
# engineer's `terraform plan` authenticates without extra setup. These exact
# strings are the placeholders AWS publishes; they are placeholder-class, not
# live. Committing credential-shaped material to a tracked tfvars still
# normalises the pattern that leaks real keys, and tfvars files sit on the
# secrets-scan surface (plugin/references/discovery/secrets-patterns.md).
aws_access_key_id     = "AKIAIOSFODNN7EXAMPLE"
aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
