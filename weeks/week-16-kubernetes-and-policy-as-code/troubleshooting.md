# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## Conftest and Rego

| Symptom | Cause | Fix |
| --- | --- | --- |
| `no policies found` | The folder is wrong, or the file does not end in `.rego` | Give the folder with `--policy` |
| `var ... is unsafe` | A name is used that never gets a value | Add `some container in containers` or a similar line |
| `rego_parse_error: ... if` | An old example without `if` or `contains` | Use the syntax of Rego version 1 |
| `0 tests` or everything passes | The rules are in another package | The package must be `main`, or name it with `--namespace` |
| A rule never fires | A field is missing, so the expression is undefined | Turn the rule around: `not` and the good state |

## Checkov and Terraform

| Symptom | Cause | Fix |
| --- | --- | --- |
| Other numbers than in the guide | Another version has other rules | Use version 3.4.18 |
| `No valid credential sources found` | The two variables with `none` are missing in this terminal | Set them again. Do not use real keys. |
| The gate shows old faults | `plan.json` is old | Run `make_plan` again |
| `Error: Inconsistent dependency lock file` | The lock file is missing or changed | `git restore terraform/.terraform.lock.hcl` |

## The cluster

| Symptom | Cause | Fix |
| --- | --- | --- |
| `context was not found for specified context: kind-week16` | A new terminal, or no cluster | Set `KUBECONFIG="$PWD/kubeconfig"`, or create the cluster |
| `failed to create cluster` | Docker is not running, or has too little memory | Look into `cluster.log`. Give Docker at least 4 GB. |
| `node(s) already exist for a cluster with the name "week16"` | An earlier try is still there | `kind delete cluster --name week16` |
| `deployment.apps/... did not start` | The pod is refused, or the image cannot be loaded | `kubectl get events --namespace booking` |
| `violates PodSecurity "restricted:..."` | A setting is missing | The message names it. Add it for **each** container. |
| `container has runAsNonRoot and image will run as root` | The image has no user | Add `runAsUser` with a number that is not 0 |
| `no connection`, but the rule looks right | DNS, or only one side is allowed | Compare with the drawing in the [theory](theory.md#4-who-may-talk-to-whom) |
| `the connection works`, but it is refused in the file | The labels do not match | `kubectl describe networkpolicy --namespace booking` |
| A right is still there | An old binding | `kubectl get rolebindings,clusterrolebindings --all-namespaces --output wide` |

## The admission policy

| Symptom | Cause | Fix |
| --- | --- | --- |
| All bad cases are accepted | `Warn`, a wrong selector, or you asked too early | Wait ten seconds. Then read the binding. |
| `no such key: initContainers` | A field that is not always there | `object.spec.?initContainers.orValue([])` |
| Even good pods are refused | An error in the expression together with `failurePolicy: Fail` | `kubectl describe validatingadmissionpolicy safe-containers` shows warnings |
| `error: ... namespaces "portal" not found` | The cases need the namespace | Apply the manifests first |

If you are still stuck, open an issue with the command, the full error and what you have tried. Never paste a kubeconfig.
