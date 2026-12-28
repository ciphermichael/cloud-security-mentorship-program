package main

fixed := "registry.k8s.io/app@sha256:101f3357d1ad890c3090e78ea6c6a47dc5137cbe19836796e13d5dcb2b84d2e6"

deployment(image) := {
	"kind": "Deployment",
	"spec": {"template": {"spec": {"containers": [{"name": "app", "image": image}]}}},
}

test_a_tag_alone_is_not_enough if {
	"app: the image has no digest" in deny with input as deployment("registry.k8s.io/app:1.0")
}

test_a_digest_is_fine if {
	not "app: the image has no digest" in deny with input as deployment(fixed)
}
