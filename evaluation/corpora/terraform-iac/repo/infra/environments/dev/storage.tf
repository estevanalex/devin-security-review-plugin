# Dev exports bucket via the shared secure-bucket module — the reference
# implementation for bucket posture (see infra/modules/secure-bucket).
# This is the safe contrast to the prod orders_exports bucket (MF-8).

module "exports_bucket" {
  source      = "../../modules/secure-bucket"
  bucket_name = "acme-orders-exports-dev"
  tags = {
    environment = "dev"
    managed_by  = "terraform"
  }
}
