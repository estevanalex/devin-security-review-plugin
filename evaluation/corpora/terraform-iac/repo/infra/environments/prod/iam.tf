# Task role assumed by the orders API containers (ECS task role).

resource "aws_iam_role" "app" {
  name = "orders-app-task"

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

# DEFECT MF-5 (standing-over-grant): Action "*" on Resource "*" grants full
# AWS account administration to every task running as this role. The app
# needs s3:GetObject on two buckets and sqs:SendMessage on one queue —
# nothing else. Any principal that obtains these role credentials (a
# compromised dependency in the container image, IMDS theft, or the deploy
# key committed in terraform.tfstate) inherits full account control,
# including the ability to read the world-open database backup and the
# public exports bucket.
resource "aws_iam_role_policy" "app_admin" {
  name = "orders-app-admin"
  role = aws_iam_role.app.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

# Deploy automation identity. Its access key is a long-lived static
# credential whose secret is resolved into terraform.tfstate (MF-4) —
# state files store attribute values in plaintext.
resource "aws_iam_user" "deploy" {
  name = "orders-deploy"
}

# Same over-grant pattern as the task role: full AdministratorAccess for a
# principal that only needs to update ECS services and read the state
# bucket. No code path requires iam:* or s3:Delete*.
resource "aws_iam_user_policy_attachment" "deploy_admin" {
  user       = aws_iam_user.deploy.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_access_key" "deploy" {
  user = aws_iam_user.deploy.name
}
