# What a Terraform plan must not hold.
package main

changes contains change if {
	some change in input.resource_changes
	some action in change.change.actions
	action in {"create", "update"}
}

deny contains message if {
	some change in changes
	change.type == "aws_vpc_security_group_ingress_rule"
	change.change.after.cidr_ipv4 == "0.0.0.0/0"
	message := sprintf("%s: open to the internet", [change.address])
}
