# The export of patient letters, and the door for the supplier.
terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

# No account is needed: the plan is made without asking AWS anything.
provider "aws" {
  region                      = "eu-west-2"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  skip_requesting_account_id  = true
}

variable "vpc_id" {
  description = "The network of the portal."
  type        = string
  default     = "vpc-0123456789abcdef0"
}

variable "partner_account" {
  description = "The account of the laboratory that fetches results."
  type        = string
  default     = "222222222222"
}

resource "aws_security_group" "supplier" {
  name        = "portal-supplier"
  description = "Access for the supplier"
  vpc_id      = var.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "supplier" {
  security_group_id = aws_security_group.supplier.id
  description       = "Remote desktop for the supplier"
  cidr_ipv6         = "2000::/3"
  from_port         = 3389
  to_port           = 3389
  ip_protocol       = "tcp"
}

resource "aws_s3_bucket" "letters" {
  bucket = "larkfield-letters-lab"
}

resource "aws_s3_bucket_policy" "letters" {
  bucket = aws_s3_bucket.letters.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "Laboratory"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${var.partner_account}:root" }
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::larkfield-letters-lab/results/*"
    }]
  })
}

resource "aws_iam_role" "support" {
  name = "portal-support"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::999999999999:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}
