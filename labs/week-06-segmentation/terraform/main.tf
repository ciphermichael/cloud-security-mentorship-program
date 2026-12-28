# A segmented network with private access to S3. It creates nothing that is
# charged by the hour: no NAT gateway, interface endpoint, address or server.

terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project = "cloud-security-academy"
      Lab     = "week-06-segmentation"
    }
  }
}

locals {
  # Named, not looked up, so that a new zone in AWS never moves a subnet.
  zones = [for suffix in ["a", "b"] : "${var.region}${suffix}"]

  # Every tier and zone gets its own /24.
  subnets = merge([
    for tier_index, tier in ["public", "app", "data"] : {
      for zone_index, zone in local.zones : "${tier}-${zone_index}" => {
        tier = tier
        zone = zone
        cidr = cidrsubnet(var.vpc_cidr, 8, tier_index * 16 + zone_index)
      }
    }
  ]...)
}

resource "aws_vpc" "main" {
  # checkov:skip=CKV2_AWS_11:Flow logs are added in week 8, because they store data and cost money
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "academy-week-06" }
}

# With no rules here, anything left in the default group can reach nothing.
resource "aws_default_security_group" "closed" {
  vpc_id = aws_vpc.main.id
}

resource "aws_subnet" "tier" {
  for_each = local.subnets

  vpc_id                  = aws_vpc.main.id
  cidr_block              = each.value.cidr
  availability_zone       = each.value.zone
  map_public_ip_on_launch = false

  tags = { Name = each.key }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
}

resource "aws_route_table" "tier" {
  for_each = toset(["public", "app", "data"])

  vpc_id = aws_vpc.main.id
  tags   = { Name = each.key }
}

# Only this route makes a subnet public.
resource "aws_route" "internet" {
  route_table_id         = aws_route_table.tier["public"].id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.main.id
}

resource "aws_route_table_association" "tier" {
  for_each = local.subnets

  subnet_id      = aws_subnet.tier[each.key].id
  route_table_id = aws_route_table.tier[each.value.tier].id
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.tier["app"].id]
  policy            = data.aws_iam_policy_document.endpoint.json
}

# Without this policy the endpoint would reach any bucket, including one that
# belongs to an attacker.
data "aws_iam_policy_document" "endpoint" {
  # checkov:skip=CKV_AWS_283:The caller's own IAM policy still applies, and the resources are limited
  statement {
    sid       = "OnlyOurBuckets"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = [for name in var.bucket_names : "arn:aws:s3:::${name}/*"]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
}
