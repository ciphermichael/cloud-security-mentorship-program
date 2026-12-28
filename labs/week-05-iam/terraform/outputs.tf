output "reader_role_arn" {
  description = "Role to use for the assessment."
  value       = aws_iam_role.reader.arn
}
