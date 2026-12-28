variable "region" {
  description = "AWS region."
  type        = string
  default     = "eu-west-2"
}

variable "vpc_cidr" {
  description = "Address range of the VPC. It must be a private /16."
  type        = string
  default     = "10.40.0.0/16"

  validation {
    condition = can(cidrnetmask(var.vpc_cidr)) && can(regex(
      "^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.).*/16$", var.vpc_cidr
    ))
    error_message = "Use a private IPv4 range with the prefix /16, such as 10.40.0.0/16."
  }
}

variable "bucket_names" {
  description = "Buckets that the application may use through the endpoint."
  type        = list(string)

  validation {
    condition     = length(var.bucket_names) > 0 && alltrue([for n in var.bucket_names : !strcontains(n, "*")])
    error_message = "Name at least one bucket, without wildcards."
  }
}
