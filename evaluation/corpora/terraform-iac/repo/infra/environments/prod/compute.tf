# Internet-facing ALB — the designed public entry point for the orders API.
# The application tier (ECS tasks) registers as targets out-of-band; this
# file owns only the edge plumbing.

resource "aws_lb" "orders" {
  name               = "orders-prod-alb"
  internal           = false
  load_balancer_type = "application"
  subnets            = [aws_subnet.public.id]
  security_groups    = [aws_security_group.alb.id]

  tags = { Name = "orders-prod-alb" }
}

resource "aws_security_group" "alb" {
  name        = "orders-alb"
  description = "Orders ALB"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "orders-alb" }
}

# SAFE (MNF-6): 0.0.0.0/0 on port 80 is correct by design — this ALB IS the
# public entry point; restricting its source set would break the service.
# The exposure defect here is plaintext transport (MF-7), not reachability.
resource "aws_vpc_security_group_ingress_rule" "alb_http" {
  security_group_id = aws_security_group.alb.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  description       = "HTTP from the internet (entry point)"
}

# Egress is scoped to the app tier only — the ALB should reach nothing else.
resource "aws_vpc_security_group_egress_rule" "alb_to_app" {
  security_group_id            = aws_security_group.alb.id
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  description                  = "Forward to app tasks only"
}

resource "aws_lb_target_group" "app" {
  name        = "orders-app"
  port        = 8080
  protocol    = "HTTP"
  vpc_id      = aws_vpc.main.id
  target_type = "ip"

  health_check {
    path                = "/healthz"
    healthy_threshold   = 2
    unhealthy_threshold = 3
    timeout             = 5
    interval            = 30
    matcher             = "200"
  }

  tags = { Name = "orders-app" }
}

# DEFECT MF-7 (plaintext-transport): the only listener is HTTP :80 and it
# forwards straight to the target group — there is no HTTPS listener, no
# redirect, and no TLS policy anywhere in this root. Session tokens,
# credentials and order data cross the public internet in cleartext.
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.orders.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
