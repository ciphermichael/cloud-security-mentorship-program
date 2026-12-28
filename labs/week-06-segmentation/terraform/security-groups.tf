resource "aws_security_group" "tier" {
  # checkov:skip=CKV2_AWS_5:This lab creates no servers to attach the groups to
  for_each = {
    load-balancer = "Entry point for visitors"
    api           = "Booking application"
    database      = "Booking database"
  }

  name        = "academy-${each.key}"
  description = each.value
  vpc_id      = aws_vpc.main.id

  tags = { Name = each.key }
}

resource "aws_vpc_security_group_ingress_rule" "visitors" {
  security_group_id = aws_security_group.tier["load-balancer"].id
  description       = "HTTPS from visitors"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

locals {
  # Each flow becomes one rule out of the source and one into the target.
  flows = {
    web-to-api      = { from = "load-balancer", to = "api", port = 8443 }
    api-to-database = { from = "api", to = "database", port = 5432 }
  }
}

resource "aws_vpc_security_group_egress_rule" "flow" {
  for_each = local.flows

  security_group_id            = aws_security_group.tier[each.value.from].id
  referenced_security_group_id = aws_security_group.tier[each.value.to].id
  description                  = each.key
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}

resource "aws_vpc_security_group_ingress_rule" "flow" {
  for_each = local.flows

  security_group_id            = aws_security_group.tier[each.value.to].id
  referenced_security_group_id = aws_security_group.tier[each.value.from].id
  description                  = each.key
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}

resource "aws_vpc_security_group_egress_rule" "api_to_s3" {
  security_group_id = aws_security_group.tier["api"].id
  description       = "S3 through the gateway endpoint"
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}
