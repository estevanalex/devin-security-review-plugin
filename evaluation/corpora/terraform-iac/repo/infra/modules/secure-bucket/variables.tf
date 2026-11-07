variable "bucket_name" {
  type        = string
  description = "Globally unique S3 bucket name."
}

variable "kms_key_arn" {
  type        = string
  default     = null
  description = "KMS key ARN for SSE-KMS. Null falls back to SSE-S3 (AES256)."
}

variable "tags" {
  type    = map(string)
  default = {}
}
