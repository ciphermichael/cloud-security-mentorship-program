# What a container must have before it may go into the cluster.
package main

containers contains container if {
	some container in input.spec.template.spec.containers
}

deny contains message if {
	some container in containers
	not startswith(container.image, "registry.k8s.io")
	message := sprintf("%s: the image comes from another registry", [container.name])
}

deny contains message if {
	some container in containers
	not contains(container.image, "@sha256:")
	message := sprintf("%s: the image has no digest", [container.name])
}
