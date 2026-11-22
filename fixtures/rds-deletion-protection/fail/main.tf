terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.70"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}

resource "aws_db_instance" "orders" {
  identifier                  = "orders"
  engine                      = "postgres"
  engine_version              = "17.4"
  instance_class              = "db.t4g.medium"
  allocated_storage           = 50
  username                    = "orders_admin"
  manage_master_user_password = true
  db_subnet_group_name        = "private-data"
  final_snapshot_identifier   = "orders-final"

  storage_encrypted                   = true
  kms_key_id                          = "arn:aws:kms:eu-west-1:111122223333:key/0d6c3f1e-5b2a-4c8e-9f17-3a2b1c0d9e8f"
  publicly_accessible                 = false
  deletion_protection                 = false
  backup_retention_period             = 14
  iam_database_authentication_enabled = true
}
