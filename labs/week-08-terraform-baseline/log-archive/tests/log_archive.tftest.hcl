# These tests use a mock provider. They need no AWS account and create nothing.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "111122223333"
    }
  }

  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }

  mock_data "aws_region" {
    defaults = {
      region = "eu-west-2"
    }
  }
}

variables {
  name = "harbourline-trail"
}

run "the_trail_covers_every_region_and_detects_changes" {
  assert {
    condition = (
      aws_cloudtrail.main.is_multi_region_trail &&
      aws_cloudtrail.main.include_global_service_events &&
      aws_cloudtrail.main.enable_log_file_validation
    )
    error_message = "The trail must cover all regions and global services, and sign its files."
  }
}

run "the_bucket_is_private_and_keeps_versions" {
  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.logs.block_public_acls,
      aws_s3_bucket_public_access_block.logs.block_public_policy,
      aws_s3_bucket_public_access_block.logs.ignore_public_acls,
      aws_s3_bucket_public_access_block.logs.restrict_public_buckets,
    ])
    error_message = "All four public access settings must be on."
  }

  assert {
    condition     = aws_s3_bucket_versioning.logs.versioning_configuration[0].status == "Enabled"
    error_message = "Versioning must be on."
  }
}

run "nobody_can_delete_logs_by_accident" {
  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement :
      s.Effect == "Deny" && s.Principal == "*" && contains(flatten([s.Action]), "s3:DeleteObjectVersion")
      if can(regex("^\\*$", s.Principal))
    ])
    error_message = "The bucket policy must deny deleting log files and their versions."
  }

  assert {
    condition     = aws_s3_bucket.logs.force_destroy == false
    error_message = "Destroying the logs must be a deliberate choice."
  }
}

run "only_our_trail_can_write" {
  assert {
    condition = alltrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement :
      s.Condition.StringEquals["aws:SourceArn"] == "arn:aws:cloudtrail:eu-west-2:111122223333:trail/harbourline-trail"
      if s.Effect == "Allow"
    ])
    error_message = "Each allow must name our trail, or another account's trail could write here."
  }
}

run "short_retention_is_refused" {
  command = plan

  variables {
    retention_days = 7
  }

  expect_failures = [var.retention_days]
}
