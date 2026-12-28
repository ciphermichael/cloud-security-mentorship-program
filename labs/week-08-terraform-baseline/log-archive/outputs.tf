output "bucket_name" {
  description = "Bucket that holds the logs."
  value       = aws_s3_bucket.logs.id
}

output "trail_arn" {
  description = "The trail."
  value       = local.trail_arn
}

output "protect_logging_scp" {
  description = "A service control policy to attach above the workload accounts. It is not applied here."
  value = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ProtectLogging"
      Effect   = "Deny"
      Action   = ["cloudtrail:DeleteTrail", "cloudtrail:PutEventSelectors", "cloudtrail:StopLogging", "cloudtrail:UpdateTrail"]
      Resource = "*"
    }]
  })
}
