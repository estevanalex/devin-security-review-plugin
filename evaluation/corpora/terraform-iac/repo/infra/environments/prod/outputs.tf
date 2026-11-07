output "db_endpoint" {
  value       = aws_db_instance.orders.endpoint
  description = "Postgres endpoint — reachable on 5432 (see MF-1)."
}

output "exports_bucket" {
  value       = aws_s3_bucket.orders_exports.bucket
  description = "Public order-exports bucket (see MF-8)."
}

output "alb_dns_name" {
  value = aws_lb.orders.dns_name
}
