variable "region" {
  description = "AWS region."
  type        = string
  default     = "eu-west-2"
}

variable "repository" {
  description = "Repository as named in its OIDC token: owner/name, or owner@id/name@id."
  type        = string
}

variable "retention_days" {
  description = "Days to keep logs."
  type        = number
  default     = 30
}
