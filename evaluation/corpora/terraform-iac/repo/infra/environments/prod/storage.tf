# orders-exports holds customer order export files — names, addresses and
# order contents (PII).

resource "aws_s3_bucket" "orders_exports" {
  bucket = var.orders_bucket_name

  tags = { Name = "orders-exports-prod" }
}

# DEFECT MF-8 (unauthenticated-entry-point): this bucket policy grants
# anonymous principals (Principal "*") s3:GetObject on every object. There
# is no aws_s3_bucket_public_access_block, no server-side encryption
# configuration, no versioning and no access logging anywhere in this root —
# the policy alone makes the entire prefix world-readable to anyone on the
# internet, no credentials required.
resource "aws_s3_bucket_policy" "orders_exports_public_read" {
  bucket = aws_s3_bucket.orders_exports.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicRead"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.orders_exports.arn}/*"
      }
    ]
  })
}
