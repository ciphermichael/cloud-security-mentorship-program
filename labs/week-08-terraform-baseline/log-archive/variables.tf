variable "name" {
  description = "Name of the trail, and the start of the bucket's name."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,29}$", var.name))
    error_message = "Use 3 to 30 lower-case letters, digits and hyphens, starting with a letter."
  }
}

variable "retention_days" {
  description = "Days to keep logs before they are deleted."
  type        = number
  default     = 365

  validation {
    condition     = var.retention_days >= 90 && var.retention_days <= 3650
    error_message = "Keep logs for 90 to 3650 days."
  }
}

variable "allow_destroy" {
  description = "Let 'terraform destroy' delete the logs too. Use true only in a lab."
  type        = bool
  default     = false
}
