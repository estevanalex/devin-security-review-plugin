# acme-order-platform-infra

Terraform for the Acme order platform's AWS footprint.

- `infra/environments/prod/` — production root module (orders API, Postgres,
  order exports bucket, deploy automation)
- `infra/environments/dev/` — dev/staging root module
- `infra/modules/secure-bucket/` — shared S3 bucket module with
  secure-by-default posture

State: prod uses the `local` backend (state is a working-tree file);
dev uses the shared S3 backend with locking and encryption. Deploys run
from `.github/workflows/deploy.yml` via GitHub OIDC — no static AWS keys
in CI.
