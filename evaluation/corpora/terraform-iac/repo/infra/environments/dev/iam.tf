resource "aws_iam_role" "app" {
  name = "orders-app-task-dev"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "ecs-tasks.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

# SAFE (MNF-3): the dev task role is scoped to exactly what the app needs —
# read objects in its own exports bucket and send messages to the dev jobs
# queue. No wildcards, no account-level actions. Contrast with the prod
# role's Action "*" / Resource "*" policy (MF-5).
resource "aws_iam_role_policy" "app_scoped" {
  name = "orders-app-scoped-dev"
  role = aws_iam_role.app.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadOwnExports"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "${module.exports_bucket.arn}/*"
      },
      {
        Sid      = "ListOwnExports"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = module.exports_bucket.arn
      },
      {
        Sid      = "SendToDevQueue"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = "arn:aws:sqs:${var.aws_region}:555123456789:orders-jobs-dev"
      }
    ]
  })
}
