variable "learner_arn" {
  description = "ARN of the IAM user that may assume the reader role. The user must have MFA."
  type        = string

  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:user/[A-Za-z0-9+=,.@_/-]+$", var.learner_arn))
    error_message = "Use the full ARN of one IAM user, not a role, an account root or a wildcard."
  }
}

variable "region" {
  description = "Region for the access analyzer."
  type        = string
  default     = "eu-west-2"
}

variable "create_analyzer" {
  description = "Create an external access analyzer. Set to false if the account already has one here."
  type        = bool
  default     = true
}
