# A practice configuration. It uses only a resource that is built in to
# Terraform, so it needs no provider, no account and no network.

terraform {
  required_version = ">= 1.11"
}

variable "retention_days" {
  description = "How long logs are kept."
  type        = number
  default     = 365

  validation {
    condition     = var.retention_days >= 90
    error_message = "Keep logs for at least 90 days."
  }
}

variable "database_password" {
  description = "A fake password for this exercise."
  type        = string
  sensitive   = true
  default     = "Not-A-Real-Password"
}

resource "terraform_data" "log_archive" {
  input = {
    name           = "harbourline-logs"
    retention_days = var.retention_days
  }
}

resource "terraform_data" "database" {
  input = {
    name     = "booking"
    password = var.database_password
  }

  # Changing the name replaces the database, as it can with a real one.
  triggers_replace = ["booking"]
}
