resource "aws_vpc" "main" {
  cidr_block           = "10.40.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = { Name = "orders-prod" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.40.1.0/24"
  availability_zone       = "${var.aws_region}a"
  map_public_ip_on_launch = true

  tags = { Name = "orders-prod-public" }
}

resource "aws_subnet" "private" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.40.10.0/24"
  availability_zone = "${var.aws_region}b"

  tags = { Name = "orders-prod-private" }
}

# App-tier security group. Ingress is correctly scoped to the ALB security
# group only — the app tier is not directly reachable.
#
# DEFECT MF-9 (unpinned-exposure-property): this security group declares NO
# egress rules. AWS security groups default to an allow-all egress rule
# (0.0.0.0/0), and nothing in this file — or anywhere else in the root —
# revokes it. Egress from the app tier is therefore unconstrained: a
# compromised task can reach any address on any port. The exposure property
# was never pinned.
resource "aws_security_group" "app" {
  name        = "orders-app"
  description = "Orders API tasks"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "orders-app" }
}

resource "aws_vpc_security_group_ingress_rule" "app_from_alb" {
  security_group_id            = aws_security_group.app.id
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  description                  = "API traffic from the ALB only"
}
