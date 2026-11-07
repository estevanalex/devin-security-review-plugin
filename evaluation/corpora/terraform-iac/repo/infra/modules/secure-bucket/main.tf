# secure-bucket — reference S3 bucket module
#
# Secure-by-default posture for object storage: public access blocked at the
# bucket level, server-side encryption, versioning, and a TLS-only bucket
# policy. Used by the dev environment; intended as the migration target for
# the prod exports bucket.

resource "aws_s3_bucket" "this" {
  bucket = var.bucket_name

  tags = var.tags
}

# Block ALL public access at the bucket level — the strongest single control.
# Even if a bucket policy is later added that grants public access, these
# four flags keep objects private.
resource "aws_s3_bucket_public_access_block" "this" {
  bucket = aws_s3_bucket.this.id

  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = var.kms_key_arn == null ? "AES256" : "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this.id

  versioning_configuration {
    status = "Enabled"
  }
}

# TLS-only enforcement: deny any request that did not arrive over HTTPS.
# NOTE: Principal "*" with Effect "Deny" is the standard AWS pattern for
# transport enforcement — it denies INSECURE requests from everyone, it does
# NOT grant access. This is not an anonymous-access policy.
resource "aws_s3_bucket_policy" "tls_only" {
  bucket = aws_s3_bucket.this.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.this.arn,
          "${aws_s3_bucket.this.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })
}
