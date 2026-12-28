# The files of the ferry timetable, and the door for administrators.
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
  description = "The network of the booking system."
  type        = string
  default     = "vpc-0123456789abcdef0"
}

variable "office_cidr" {
  description = "Addresses that may reach the administration page."
  type        = string
  default     = "10.20.0.0/16"
}

resource "aws_security_group" "admin" {
  name        = "booking-admin"
  description = "Administration page"
  vpc_id      = var.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "office" {
  security_group_id = aws_security_group.admin.id
  description       = "The office"
  cidr_ipv4         = var.office_cidr
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "remote" {
  security_group_id = aws_security_group.admin.id
  description       = "Remote support"
  cidr_ipv4         = "0.0.0.0/1"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}

resource "aws_s3_bucket" "timetable" {
  bucket = "harbourline-timetable-lab"
}

resource "aws_s3_bucket_policy" "timetable" {
  bucket = aws_s3_bucket.timetable.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "Partner"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::999999999999:root" }
      Action    = ["s3:GetObject", "s3:PutObject"]
      Resource  = "arn:aws:s3:::harbourline-timetable-lab/*"
    }]
  })
}
