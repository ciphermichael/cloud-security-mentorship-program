# These tests use a mock provider. They need no AWS account and create nothing.
# They prove what the code asks for, not how AWS behaves.

mock_provider "aws" {
  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

variables {
  bucket_names = ["harbourline-ticket-templates"]
}

run "only_the_public_tier_has_an_internet_route" {
  command = apply

  assert {
    condition     = aws_route.internet.route_table_id == aws_route_table.tier["public"].id
    error_message = "The internet route must belong to the public tier."
  }

  assert {
    condition     = alltrue([for s in aws_subnet.tier : s.map_public_ip_on_launch == false])
    error_message = "No subnet may give out public addresses by itself."
  }
}

run "only_https_on_the_load_balancer_is_open_to_everyone" {
  command = apply

  assert {
    condition = alltrue([
      for rule in aws_vpc_security_group_ingress_rule.flow :
      rule.cidr_ipv4 == null && rule.cidr_ipv6 == null && rule.referenced_security_group_id != null
    ])
    error_message = "Rules between tiers must name a security group, not a range."
  }

  assert {
    condition = (
      aws_vpc_security_group_ingress_rule.visitors.from_port == 443 &&
      aws_vpc_security_group_ingress_rule.visitors.to_port == 443 &&
      aws_vpc_security_group_ingress_rule.visitors.security_group_id == aws_security_group.tier["load-balancer"].id
    )
    error_message = "Visitors may reach only port 443 on the load balancer."
  }
}

run "the_database_starts_no_connections" {
  command = apply

  assert {
    condition = alltrue([
      for rule in aws_vpc_security_group_egress_rule.flow :
      rule.security_group_id != aws_security_group.tier["database"].id
    ])
    error_message = "The database needs no outbound rule."
  }
}

run "the_endpoint_reaches_only_named_buckets" {
  command = apply

  assert {
    condition = (
      data.aws_iam_policy_document.endpoint.statement[0].resources
      == toset(["arn:aws:s3:::harbourline-ticket-templates/*"])
    )
    error_message = "The endpoint policy must name our buckets."
  }

  assert {
    condition     = aws_vpc_endpoint.s3.route_table_ids == toset([aws_route_table.tier["app"].id])
    error_message = "Only the application tier uses S3."
  }
}

run "a_public_range_is_refused" {
  command = plan

  variables {
    vpc_cidr = "8.8.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_wildcard_bucket_is_refused" {
  command = plan

  variables {
    bucket_names = ["*"]
  }

  expect_failures = [var.bucket_names]
}
