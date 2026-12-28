output "vpc_id" {
  description = "The network."
  value       = aws_vpc.main.id
}

output "subnet_cidrs" {
  description = "Address range of each subnet."
  value       = { for name, subnet in aws_subnet.tier : name => subnet.cidr_block }
}
