# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** A policy refuses bad deployments in the pipeline. Why is a second gate in the cluster needed?

- A. Rego is slow
- B. Somebody with access to the cluster does not have to use the pipeline
- C. Pipelines cannot read YAML
- D. It is not needed

**2.** You delete a `ClusterRoleBinding` from your file and run `kubectl apply` again. What happens to the binding in the cluster?

- A. It is deleted
- B. It stays, and so do the rights
- C. It is disabled
- D. The command fails

**3.** A Rego rule refuses a container if `container.resources.limits.memory > 512`. What happens to a container without a limit?

- A. It is refused
- B. It is accepted, because the expression is undefined
- C. Conftest stops with an error
- D. The limit is set to 512

**4.** After a default-deny policy for incoming and outgoing traffic, `web` cannot reach `app.booking`, although port 8080 is allowed on both sides. What is the most likely reason?

- A. The image has no digest
- B. DNS is not allowed
- C. The port must be 443
- D. The namespace needs a label

**5.** An admission policy has `validationActions: [Warn]`. What does it do with a bad pod?

- A. It refuses the pod
- B. It accepts the pod and shows a message
- C. It deletes the pod later
- D. Nothing at all

## Short answers

**6.** An account may change deployments, and it may not read secrets. How could it still get the text of a secret in this namespace?

**7.** Why does a policy read a Terraform plan, and not only the `.tf` files? Name one risk of a plan file.

## Scenarios

**8.** Checkov reports eight findings, and none is important. Your colleague says, "So the configuration is safe." What do you answer?

**9.** You want to refuse images without a digest in a cluster with forty teams. How do you introduce the rule?

## Troubleshooting

**10.** `kubectl create -f deployment.yaml` says "created", but there is no pod. Where do you look, and what are two likely reasons?

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **B.** The pipeline informs early. Only the cluster sees every request.
2. **B.** `apply` does not remove what is missing in the file. Delete it, and check with `kubectl auth can-i`.
3. **B.** A missing field makes the expression undefined, so the rule does not fire. Write "refuse if there is no good limit".
4. **B.** The name cannot be found. Allow port 53 to the DNS pods, for UDP and TCP.
5. **B.** The user sees a warning, and the pod starts.
6. It changes a deployment, so that a container mounts the secret and shows it. An admission policy can limit which images and settings are allowed. Very sensitive secrets belong in another namespace or in an external store.
7. The plan holds the values after all variables, and it says what will change. It can hold secrets in plain text, so protect it and delete it.
8. The scanner knows common mistakes. It does not know which accounts are yours, or who may see a page. Somebody has to read the changes, and rules of our own should cover our business.
9. Begin with `Warn` and `Audit`, and look at who is affected. Help the teams, give them the same rule in the pipeline, and name a date. Then switch to `Deny`. Keep exceptions small, with an owner and an end.
10. In the events of the replica set: `kubectl describe replicaset` or `kubectl get events`. Likely reasons are an admission policy, the Pod Security level of the namespace, or a quota.

</details>
