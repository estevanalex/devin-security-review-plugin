output "arn" {
  value       = aws_s3_bucket.this.arn
  description = "Bucket ARN — use for IAM policy Resource scoping."
}

output "bucket" {
  value       = aws_s3_bucket.this.bucket
  description = "Bucket name."
}

output "id" {
  value       = aws_s3_bucket.this.id
}
