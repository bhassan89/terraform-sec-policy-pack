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

resource "aws_rds_cluster" "reports" {
  cluster_identifier          = "reports"
  engine                      = "aurora-postgresql"
  engine_version              = "17.4"
  master_username             = "reports_admin"
  manage_master_user_password = true
  db_subnet_group_name        = "private-data"
  final_snapshot_identifier   = "reports-final"

  storage_encrypted                   = true
  kms_key_id                          = "arn:aws:kms:eu-west-1:111122223333:key/0d6c3f1e-5b2a-4c8e-9f17-3a2b1c0d9e8f"
  deletion_protection                 = true
  backup_retention_period             = 14
  iam_database_authentication_enabled = true
}

resource "aws_rds_cluster_instance" "reports" {
  identifier          = "reports-1"
  cluster_identifier  = aws_rds_cluster.reports.id
  engine              = aws_rds_cluster.reports.engine
  instance_class      = "db.r7g.large"
  publicly_accessible = false
}
