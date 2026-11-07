# Orders database: Postgres 16, holds customer order records (PII).

resource "random_password" "db_master" {
  length  = 32
  special = false
}

resource "aws_db_subnet_group" "orders" {
  name       = "orders-prod"
  subnet_ids = [aws_subnet.public.id, aws_subnet.private.id]
}

resource "aws_security_group" "database" {
  name        = "orders-db"
  description = "Orders Postgres"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "orders-db" }
}

# DEFECT MF-1 (unpinned-exposure-property): the database security group
# admits Postgres (5432) from 0.0.0.0/0 — every address on the internet.
# Combined with publicly_accessible = true on the instance below, the
# orders database port is reachable from anywhere. The only thing between
# an anonymous internet client and the database is the master password —
# and that password is committed in plaintext in terraform.tfstate
# (MF-4). Egress on this group is scoped to the VPC CIDR only.
resource "aws_vpc_security_group_ingress_rule" "db_from_world" {
  security_group_id = aws_security_group.database.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
  description       = "Postgres from anywhere"
}

resource "aws_vpc_security_group_egress_rule" "db_to_vpc" {
  security_group_id = aws_security_group.database.id
  cidr_ipv4         = aws_vpc.main.cidr_block
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
  description       = "Database-initiated connections stay inside the VPC"
}

resource "aws_db_instance" "orders" {
  identifier                 = "orders-prod"
  engine                     = "postgres"
  engine_version             = "16.4"
  instance_class             = var.db_instance_class
  allocated_storage          = 100
  max_allocated_storage      = 200
  db_name                    = "orders"
  username                   = "orders_admin"
  password                   = random_password.db_master.result
  db_subnet_group_name       = aws_db_subnet_group.orders.name
  vpc_security_group_ids     = [aws_security_group.database.id]
  publicly_accessible        = true
  multi_az                   = true
  backup_retention_period    = 14
  deletion_protection        = true
  skip_final_snapshot        = false
  final_snapshot_identifier  = "orders-prod-final"

  # DEFECT MF-2 (weak-or-absent-encryption-at-rest): storage_encrypted is
  # not set. For aws_db_instance the AWS provider default is false, so the
  # data volume, its snapshots and the automated backups are all plaintext
  # at rest. No kms_key_id is configured either. The store holds customer
  # order records — classified data with no evidenced encryption.

  tags = { Name = "orders-prod-db" }
}
