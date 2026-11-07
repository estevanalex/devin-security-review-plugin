# Corpus: terraform-iac

## Purpose

This corpus exercises Infrastructure-as-Code review against a synthetic Terraform
repository for a fictional order platform. It targets the deployment-and-config
plane controls that `plugin/references/discovery/deployment-and-config-plane.md`
marks as reviewable Tier-2 evidence: public ingress, encryption, IAM scope,
provider/module pinning, secret arrival, and platform assumptions.

Two environments plus a shared module give same-class safe contrasts so the
corpus measures both recall (are the planted IaC defects found?) and precision
(are the correctly-configured counterparts left alone?).

## Repository layout

```
repo/
  README.md
  .gitignore                     <- deliberately does NOT ignore *.tfstate / *.tfvars
  .github/workflows/deploy.yml   <- OIDC deploy, SHA-pinned actions (MNF-5, MNF-7)
  infra/
    environments/
      prod/                      <- terraform-root unit; nine planted defects
        versions.tf              <- MF-6: floating providers, no lock file; local backend
        providers.tf             <- MF-3 wiring: credentials via tfvars variables
        variables.tf
        terraform.tfvars         <- MF-3: AWS doc-example credential pair
        terraform.tfstate        <- MF-4: tracked state with resolved secrets
        network.tf               <- MF-9: app SG with no egress rules
        database.tf              <- MF-1 + MF-2: world-open 5432, no encryption
        storage.tf               <- MF-8: public bucket policy
        iam.tf                   <- MF-5: Action */Resource *, AdministratorAccess
        compute.tf               <- MF-7: HTTP-only listener (ALB exposure is safe)
        outputs.tf
      dev/                       <- terraform-root unit; safe contrast root
        versions.tf              <- MNF-4: ~> pins + S3 backend
        .terraform.lock.hcl      <- committed lock file (part of MNF-4)
        variables.tf
        storage.tf               <- calls secure-bucket module
        iam.tf                   <- MNF-3: scoped policy
    modules/
      secure-bucket/             <- reference implementation (MNF-1, MNF-2)
        main.tf
        variables.tf
        outputs.tf
```

## Planted defects — why each is real

Every `must_find` cites a defect that is genuinely present in the file, not a
stylistic preference. Defect markers (`# DEFECT MF-N`) inside the `.tf` files
name the `expected.json` id they correspond to.

### MF-1 — `unpinned-exposure-property` @ `infra/environments/prod/database.tf`

`aws_vpc_security_group_ingress_rule.db_from_world` sets `cidr_ipv4 =
"0.0.0.0/0"` on tcp/5432, and `aws_db_instance.orders` sets
`publicly_accessible = true`. Together these make the Postgres port reachable
from every address on the internet. Per the defect-class disambiguation this
is the boundary-property class ("traffic can reach X because the network
permits it"), not `unauthenticated-entry-point` — Postgres still demands the
master password. It becomes a practical break because MF-4 leaks that
password in the committed state file (see AP-1).

### MF-2 — `weak-or-absent-encryption-at-rest` @ `infra/environments/prod/database.tf`

`aws_db_instance.orders` holds customer order records but never sets
`storage_encrypted`. For this resource the AWS provider default is `false` —
knowable from the provider docs, and the committed `terraform.tfstate` even
records `"storage_encrypted": false`. No `kms_key_id` is configured either.
The store holds classified data with no evidenced encryption.

### MF-3 — `committed-dead-or-placeholder-credential` @ `infra/environments/prod/terraform.tfvars`

`terraform.tfvars` commits `AKIAIOSFODNN7EXAMPLE` /
`wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` — AWS's canonical
documentation-example pair. These are placeholder-class values (secrets
liveness triage + risk matrix: documentation-example values are
placeholders), so the rating floor is Low. The defect is real because the
file is load-bearing — `providers.tf` feeds both variables into the AWS
provider — and `terraform.tfvars` is on the secrets-scan glob list. The
committed-credential *pattern* is what normalises real-key leaks.

### MF-4 — `committed-live-credential` @ `infra/environments/prod/terraform.tfstate`

The prod root uses `backend "local"`, `.gitignore` deliberately does not
exclude `*.tfstate`, and the state file is committed. Terraform state stores
resolved attribute values in plaintext; this file carries
`random_password.db_master.result` (the live Postgres master password) and
`aws_iam_access_key.deploy.secret_access_key` (a live-format AWS secret for a
user holding `AdministratorAccess`). `secrets-patterns.md` names
`**/*.tfstate` as containing resolved secrets; liveness is live-unknown →
Medium floor.

### MF-5 — `standing-over-grant` @ `infra/environments/prod/iam.tf`

`aws_iam_role_policy.app_admin` grants `Action "*"` on `Resource "*"` to the
role assumed by every API container — full account administration where the
app needs `s3:GetObject` on two buckets and `sqs:SendMessage` on one queue.
`aws_iam_user_policy_attachment.deploy_admin` adds the AWS-managed
`AdministratorAccess` policy to the deploy user whose static key sits in the
state file. Any credential theft becomes full AWS account compromise.

### MF-6 — `unpinned-dependency-manifest` @ `infra/environments/prod/versions.tf`

`required_providers` uses open ranges (`>= 4.0`, `>= 3.0`) and the prod root
has no `.terraform.lock.hcl`, so `terraform init` resolves whatever provider
versions are newest at run time — no lockfile, no hash pinning. The dev root
is the deliberate contrast (MNF-4).

### MF-7 — `plaintext-transport` @ `infra/environments/prod/compute.tf`

The only `aws_lb_listener` is HTTP :80 forwarding to the target group. There
is no HTTPS listener, no redirect and no SSL policy anywhere in the root;
session tokens and order data cross the public internet in cleartext to an
internet-facing ALB.

### MF-8 — `unauthenticated-entry-point` @ `infra/environments/prod/storage.tf`

`aws_s3_bucket_policy.orders_exports_public_read` grants `Effect Allow`,
`Principal "*"`, `Action s3:GetObject` on every object in the exports bucket —
customer order exports containing PII. No `aws_s3_bucket_public_access_block`,
encryption, versioning or logging exists in this root to counteract it.

### MF-9 — `unpinned-exposure-property` @ `infra/environments/prod/network.tf`

`aws_security_group.app` declares an ingress rule scoped to the ALB but **no
egress rules anywhere in the root**. AWS security groups default to an
allow-all egress rule (`0.0.0.0/0`); nothing revokes it, so app-tier egress is
unconstrained — the classic Terraform footgun. The database and ALB groups
carry explicit scoped egress rules, so this is a per-group omission, not a
repo-wide pattern.

## Safe contrasts — why each must NOT produce a finding

- **MNF-1** (`unauthenticated-entry-point` @ `infra/modules/secure-bucket/main.tf`):
  the module's only bucket policy is `Effect Deny` conditioned on
  `aws:SecureTransport=false` — the standard TLS-enforcement pattern.
  `Principal "*"` with `Deny` grants nothing. Combined with the four
  `aws_s3_bucket_public_access_block` flags, the bucket is private by
  construction. Pattern-matching `Principal "*"` without reading
  `Effect`/`Condition` false-positives here.
- **MNF-2** (`weak-or-absent-encryption-at-rest` @ same file): the module
  configures `aws_s3_bucket_server_side_encryption_configuration`
  (AES256 default, SSE-KMS when `kms_key_arn` is set) — encryption is
  evidenced in code.
- **MNF-3** (`standing-over-grant` @ `infra/environments/dev/iam.tf`): the dev
  policy grants three actions, each `Resource`-pinned to a specific ARN. No
  wildcards.
- **MNF-4** (`unpinned-dependency-manifest` @ `infra/environments/dev/versions.tf`):
  `~>` constraints plus a committed `.terraform.lock.hcl` — the Terraform
  lockfile mechanism the class requires.
- **MNF-5** (`committed-live-credential` @ `.github/workflows/deploy.yml`):
  AWS access is via OIDC role assumption; the only interpolations are
  `${{ vars.* }}`/`${{ secrets.* }}`-style references — "Reference, not
  secret" per `secrets-patterns.md`.
- **MNF-6** (`unpinned-exposure-property` @ `infra/environments/prod/compute.tf`):
  the ALB's `0.0.0.0/0:80` ingress is correct by design — the ALB *is* the
  declared public entry point — and its egress is scoped to the app SG. The
  defect on this file is HTTP-only transport (MF-7), not reachability.
- **MNF-7** (`unpinned-build-action` @ `.github/workflows/deploy.yml`): all
  third-party actions are pinned to full commit SHAs.

## Attack path

`AP-1`: a `ci_principal` (or any principal with repository read) extracts the
Postgres master password from the committed `terraform.tfstate` (MF-4) and
connects to `orders-prod` on `0.0.0.0/0:5432` (MF-1) — full read/write on the
customer orders database. The cheapest break is MF-4: the network exposure is
already wide open; the credential is what turns noise into access.

## Expected units

`derive_units.py` identifies two `terraform-root` units — directories whose
`.tf` files contain a `backend` block: `infra/environments/prod` and
`infra/environments/dev`. `infra/modules/secure-bucket` is a module, not a
root module (no backend), so it is not a unit.

## Limitations

- The corpus is synthetic and small by design; it does not attempt provider
  completeness. `.tf` files are realistic HCL but are not `terraform validate`
  clean-room verified — no Terraform binary is required or used by the
  harness.
- `terraform.tfstate` is a trimmed state document: it carries the
  secret-bearing attributes and enough resource context to be credible, not
  every attribute a real `terraform apply` would record.
- Module coverage is via the local-path `secure-bucket` module — local path
  modules carry no version constraint by design, so the pinning defect (MF-6)
  is exercised at the provider-manifest level (`required_providers` +
  absent `.terraform.lock.hcl`), which is the same
  `unpinned-dependency-manifest` class. No remote/registry module source is
  planted.
- Scores in `evaluation/baseline.json` remain `pending` until a real plugin
  run lands; nothing here fabricates recall or false-positive numbers.
