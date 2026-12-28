# Creates a read-only role for the IAM assessment and, if wanted, an external
# access analyzer. It creates no user, access key or public access.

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
      Lab     = "week-05-iam"
    }
  }
}

data "aws_iam_policy_document" "trust" {
  statement {
    sid     = "LearnerWithMfa"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [var.learner_arn]
    }

    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
}

resource "aws_iam_role" "reader" {
  name                 = "academy-iam-reader"
  description          = "Read-only access for the week 5 IAM assessment"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "reader" {
  name   = "read-iam-configuration"
  role   = aws_iam_role.reader.id
  policy = file("${path.module}/../../../projects/02-aws-iam-assessment/policies/collector-permissions.json")
}

resource "aws_accessanalyzer_analyzer" "external" {
  count = var.create_analyzer ? 1 : 0

  analyzer_name = "academy-external-access"
  type          = "ACCOUNT"
}
