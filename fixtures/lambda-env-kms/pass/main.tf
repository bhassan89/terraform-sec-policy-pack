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

resource "aws_lambda_function" "api" {
  function_name = "orders-api"
  role          = "arn:aws:iam::111122223333:role/orders-api"
  runtime       = "python3.13"
  handler       = "app.handler"
  s3_bucket     = "artifacts-111122223333"
  s3_key        = "orders-api.zip"
  kms_key_arn   = "arn:aws:kms:eu-west-1:111122223333:key/0d6c3f1e-5b2a-4c8e-9f17-3a2b1c0d9e8f"

  environment {
    variables = {
      TABLE_NAME = "orders"
      LOG_LEVEL  = "info"
    }
  }
}
