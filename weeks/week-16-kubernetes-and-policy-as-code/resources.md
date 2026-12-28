# Resources

Links were checked on 28 December 2026. Start with the entries marked **Core**.

## Kubernetes

- **Core:** [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- **Core:** [Good practices for RBAC](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)
- **Core:** [Network policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Security checklist](https://kubernetes.io/docs/concepts/security/security-checklist/)
- [kind: quick start](https://kind.sigs.k8s.io/docs/user/quick-start/)

## Policies

- **Core:** [Rego: the policy language](https://www.openpolicyagent.org/docs/policy-language)
- **Core:** [Validating admission policy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)
- [Conftest](https://www.conftest.dev/)
- [CEL in Kubernetes](https://kubernetes.io/docs/reference/using-api/cel/)
- [Gatekeeper](https://open-policy-agent.github.io/gatekeeper/website/docs/howto/) and [Kyverno](https://kyverno.io/docs/)

## Terraform

- [Checkov: scanning with Terraform](https://www.checkov.io/7.Scan%20Examples/Terraform.html)
- [Terraform: the JSON format of a plan](https://developer.hashicorp.com/terraform/internals/json-format)

## Going further

- The [threat matrix for Kubernetes](https://microsoft.github.io/Threat-Matrix-for-Kubernetes/) of Microsoft orders attacks by phase, as you know it from [week 11](../week-11-threat-hunting-and-attack/README.md).
- Read [`check_cluster.py`](../../labs/week-16-kubernetes/check_cluster.py). Which connection that must fail would you add next?
