# Lab guide: two gates for a cluster

<!-- lab: labs/week-16-kubernetes -->

Harbourline has moved its booking system to Kubernetes. It works, so everybody is happy. But every part of the cluster can talk to the database, the release pipeline owns the whole cluster, and anybody can start any image. You will close these doors, and then write rules so that they stay closed.

| Part | Task | Needs | Cost |
| --- | --- | --- | --- |
| 1 | A gate in the pipeline for manifests | Conftest | Free |
| 2 | A gate for Terraform, and what a scanner misses | Conftest, Checkov, Terraform | Free |
| 3 | Harden the booking system in a cluster | Docker, kind, kubectl | Free |
| 4 | A gate at the door of the cluster | Docker, kind, kubectl | Free |

Everything runs on your own computer. Part 2 makes a plan for AWS, but it needs no account and never applies the plan. **Do not run `terraform apply` in this lab.**

The commands and outputs are tested automatically on Ubuntu. Parts 3 and 4 have not been tested on macOS or Windows.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then install the tools. Compare the checksum of each file that you download with the one on its release page:

| Tool | Tested version | Where |
| --- | --- | --- |
| Conftest | 0.71.1 | [Releases](https://github.com/open-policy-agent/conftest/releases/tag/v0.71.1) |
| Checkov | 3.4.18 | `pipx install checkov==3.4.18` |
| Terraform | 1.17.3 | You have it from [week 8](../week-08-terraform-baseline-and-logging/lab-guide.md) |
| kind | 0.33.0 | [Releases](https://github.com/kubernetes-sigs/kind/releases/tag/v0.33.0) |
| kubectl | 1.37 | [Install tools](https://kubernetes.io/docs/tasks/tools/) |

[pipx](https://pipx.pypa.io/stable/) gives Checkov an environment of its own. Checkov brings many packages with it, and some have known vulnerabilities, so keep it away from your other tools.

If your computer cannot run Docker, do parts 1 and 2, and read the rest.

```bash
cd labs/week-16-kubernetes
```

## Part 1: a gate for manifests

`policy/images.rego` holds rules in [Rego](https://www.openpolicyagent.org/docs/policy-language), and Conftest applies them to files.

**1. Read the rules and run their tests:**

<!-- run: conftest -->

```bash
conftest verify --no-color --policy policy
```

<!-- output -->

```text
2 tests, 2 passed, 0 warnings, 0 failures, 0 exceptions, 0 skipped
```

All green. Is the policy good? The tests only ask what their author thought of.

**2. Try it with cases that somebody else wrote.** The file `good-pod.yaml` must be accepted, and `bad-no-digest.yaml` must be refused:

<!-- run: conftest -->

```bash
python check_policy.py pipeline policy cases/pods cases/workloads
```

<!-- output -->

```text
FAIL bad-first-container: accepted
FAIL bad-no-digest: accepted
FAIL bad-no-memory-limit: accepted
FAIL bad-other-registry: accepted
FAIL bad-second-container: accepted
FAIL bad-similar-registry: accepted
FAIL bad-writable: accepted
ok   good-first-container
ok   good-pod
FAIL bad-cronjob: accepted
ok   bad-deployment
FAIL bad-list: accepted
ok   good-cronjob
ok   good-deployment
ok   good-service
6 of 15 cases end well.
```

Look at the bad cases that were accepted. For each one, write down **why** the rule did not see it.

**3. Repair the policy** until all 15 cases end well. Add the two missing rules: a limit for memory, and a file system that cannot be changed.

- A `Pod` has its containers in another place than a `Deployment` or a `CronJob`. A `List` holds other objects. You can name each place, or use [`walk`](https://www.openpolicyagent.org/docs/policy-reference/builtins/graph) to look everywhere.
- `initContainers` start before the others and can do the same harm.
- `registry.k8s.io.outside.example` belongs to somebody else.

<details>
<summary>One possible policy. Try for an hour first.</summary>

<!-- file: policy/images.rego -->

```rego
# What a container must have before it may go into the cluster.
package main

# Look at every level of the file, so that no kind of object is forgotten.
containers contains container if {
	some value
	walk(input, [_, value])
	some field in ["containers", "initContainers"]
	some container in value[field]
}

deny contains message if {
	some container in containers
	not startswith(container.image, "registry.k8s.io/")
	message := sprintf("%s: the image comes from another registry", [container.name])
}

deny contains message if {
	some container in containers
	not regex.match(`@sha256:[0-9a-f]{64}$`, container.image)
	message := sprintf("%s: the image has no digest", [container.name])
}

deny contains message if {
	some container in containers
	not container.resources.limits.memory
	message := sprintf("%s: there is no limit for memory", [container.name])
}

deny contains message if {
	some container in containers
	not container.securityContext.readOnlyRootFilesystem
	message := sprintf("%s: the container can change its own files", [container.name])
}
```

</details>

<!-- run: conftest -->

```bash
python check_policy.py pipeline policy cases/pods cases/workloads | tail -n 1
```

<!-- output -->

```text
15 of 15 cases end well.
```

**4. Add a test** of your own to `policy/images_test.rego`, for one case that the first policy missed. A rule without a test breaks silently.

**5. Now ask about the real files:**

<!-- run: conftest -->

```bash
conftest test --no-color --policy policy booking | grep -c '^FAIL'
```

<!-- output -->

```text
9
```

You will repair these in part 3.

## Part 2: a gate for Terraform

The folder `terraform` holds a bucket with timetables and a door for administrators. It has never been applied.

**1. Scan it:**

<!-- run: checkov -->

```bash
checkov --directory terraform --framework terraform --var-file terraform/production.tfvars --compact --quiet > scan.txt 2> /dev/null
grep '^Passed' scan.txt
grep '^Check' scan.txt | sort
```

<!-- output -->

```text
Passed checks: 23, Failed checks: 8, Skipped checks: 0
Check: CKV2_AWS_5: "Ensure that Security Groups are attached to another resource"
Check: CKV2_AWS_61: "Ensure that an S3 bucket has a lifecycle configuration"
Check: CKV2_AWS_62: "Ensure S3 buckets should have event notifications enabled"
Check: CKV2_AWS_6: "Ensure that S3 bucket has a Public Access block"
Check: CKV_AWS_144: "Ensure that S3 bucket has cross-region replication enabled"
Check: CKV_AWS_145: "Ensure that S3 buckets are encrypted with KMS by default"
Check: CKV_AWS_18: "Ensure the S3 bucket has access logging enabled"
Check: CKV_AWS_21: "Ensure all data stored in the S3 bucket have versioning enabled"
```

**2. Now read `main.tf` and `production.tfvars` yourself.** There are three faults that let strangers in. Find them before you go on.

<details>
<summary>Which three, and why did the scanner miss them?</summary>

| Fault | Why it was missed |
| --- | --- |
| `production.tfvars` opens the administration page to `0.0.0.0/0` | The scanner's rules look at certain ports, such as 22 and 3389. This is 443. Only you know that this page is not for the public. |
| Port 22 is open to `0.0.0.0/1` | The rule looks for `0.0.0.0/0`. This is half of the internet. |
| Account 999999999999 may read and write the bucket | It is a valid account. The scanner cannot know that you have no such partner. |

</details>

None of the eight findings is one of these three. The scanner is still useful. Which two of its findings would you repair first, and which would you close with a reason?

**3. Look at the plan and not at the text.** A plan holds the values after all variables are filled in:

<!-- run: conftest terraform -->

```bash
export AWS_ACCESS_KEY_ID=none AWS_SECRET_ACCESS_KEY=none
make_plan() {
  terraform -chdir=terraform plan -input=false -var-file=production.tfvars -out=lab.tfplan > plan.log 2>&1 || cat plan.log
  terraform -chdir=terraform show -json lab.tfplan > plan.json
}
terraform -chdir=terraform init -input=false > init.log 2>&1 || cat init.log
make_plan
conftest test --no-color --policy plan plan.json | grep '^FAIL'
```

<!-- output -->

```text
FAIL - plan.json - main - aws_vpc_security_group_ingress_rule.office: open to the internet
```

The words `none` are there because the provider wants some value. They open nothing.

**4. Improve `plan/network.rego`** so that it finds all three.

- Do not list bad networks. List your own, and refuse the rest. [`net.cidr_contains`](https://www.openpolicyagent.org/docs/policy-reference/builtins/net) helps.
- Harbourline has one account, 111111111111.
- What if a value is only known after the change? Then the plan holds it in `after_unknown`, and your rule sees nothing.

<details>
<summary>One possible policy</summary>

<!-- file: plan/network.rego -->

```rego
# What a Terraform plan must not hold.
package main

own_networks := ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

own_accounts := {"111111111111"}

changes contains change if {
	some change in input.resource_changes
	some action in change.change.actions
	action in {"create", "update"}
}

own_address(cidr) if {
	some network in own_networks
	net.cidr_contains(network, cidr)
}

deny contains message if {
	some change in changes
	change.type == "aws_vpc_security_group_ingress_rule"
	cidr := change.change.after.cidr_ipv4
	is_string(cidr)
	not own_address(cidr)
	message := sprintf("%s: open to %s", [change.address, cidr])
}

deny contains message if {
	some change in changes
	change.type == "aws_s3_bucket_policy"
	some account in regex.find_n(`\b[0-9]{12}\b`, change.change.after.policy, -1)
	not account in own_accounts
	message := sprintf("%s: gives rights to account %s", [change.address, account])
}

# A value that is known only after the change cannot be checked before it.
read_above := {
	"aws_vpc_security_group_ingress_rule": "cidr_ipv4",
	"aws_s3_bucket_policy": "policy",
}

deny contains message if {
	some change in changes
	field := read_above[change.type]
	change.change.after_unknown[field] == true
	message := sprintf("%s: %s is not known yet", [change.address, field])
}
```

</details>

<!-- run: conftest terraform -->

```bash
conftest test --no-color --policy plan plan.json | grep '^FAIL' | sort
```

<!-- output -->

```text
FAIL - plan.json - main - aws_s3_bucket_policy.timetable: gives rights to account 999999999999
FAIL - plan.json - main - aws_vpc_security_group_ingress_rule.office: open to 0.0.0.0/0
FAIL - plan.json - main - aws_vpc_security_group_ingress_rule.remote: open to 0.0.0.0/1
```

**5. Test the rule for unknown values.** It never fired, so you do not know whether it works:

<!-- file: plan/network_test.rego -->

```rego
package main

plan(after, unknown) := {"resource_changes": [{
	"address": "aws_s3_bucket_policy.x",
	"type": "aws_s3_bucket_policy",
	"change": {"actions": ["create"], "after": after, "after_unknown": unknown},
}]}

test_an_unknown_policy_is_refused if {
	count(deny) == 1 with input as plan({}, {"policy": true})
}

test_our_own_account_is_fine if {
	count(deny) == 0 with input as plan({"policy": "arn:aws:iam::111111111111:root"}, {})
}
```

<!-- run: conftest -->

```bash
conftest verify --no-color --policy plan
```

<!-- output -->

```text
2 tests, 2 passed, 0 warnings, 0 failures, 0 exceptions, 0 skipped
```

**6. Repair the Terraform files** until the gate has nothing to say. Make a new plan each time with `make_plan`. An old plan is a photo of old files.

## Part 3: harden the booking system

**1. Start a practice cluster.** The first line keeps its settings in this folder, so that you cannot touch another cluster by mistake:

<!-- run: docker kind kubectl -->

```bash
export KUBECONFIG="$PWD/kubeconfig"
kind create cluster --config cluster.yaml --wait 120s > cluster.log 2>&1 || cat cluster.log
kubectl config current-context
```

<!-- output -->

```text
kind-week16
```

In a new terminal, set `KUBECONFIG` again.

**2. Install the booking system,** and another team beside it. Then ask who reaches what:

<!-- run: docker kind kubectl -->

```bash
kubectl apply -f visitors.yaml -f booking > /dev/null
kubectl rollout status deployment/visitor --namespace visitors --timeout=180s > /dev/null
python check_cluster.py checks.json
```

<!-- output -->

```text
ok   all three parts are running
ok   the web page reaches the app
ok   the app reaches the database
FAIL the web page does not reach the database: the connection works
FAIL visitors do not reach the app: the connection works
FAIL the app does not reach others: the connection works
ok   a release may change a deployment
FAIL a release may not read secrets: it may
FAIL a release may not give rights: it may
FAIL a release may not change other teams: it may
FAIL no container holds a key for Kubernetes: a token is in: app, database, web
FAIL a privileged container is refused: it is accepted
4 of 12 checks pass.
```

**3. Repair it.** Work in this order, apply after each step, and run the check again:

1. **Pods:** satisfy your policy from part 1. Then add the label `pod-security.kubernetes.io/enforce: restricted` to the namespace, with a fixed version. Kubernetes tells you what is still missing.
2. **Keys:** none of the three programs talks to Kubernetes. So they need no key for it.
3. **Rights:** the release pipeline changes deployments in one namespace, and nothing else. Write a `Role` and a `RoleBinding`.
4. **Network:** refuse everything, and then allow what the drawing in the [theory](theory.md#4-who-may-talk-to-whom) shows. Do not forget the names.

`kubectl explain deployment.spec.template.spec.securityContext` shows the fields of an object without the internet.

<details>
<summary>One possible answer: the pods</summary>

<!-- file: booking/10-app.yaml -->

```yaml
# The booking system: a web page, its program and the database.
# The image is a test server from the Kubernetes project. It plays all three.
---
apiVersion: v1
kind: Namespace
metadata:
  name: booking
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.37
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: booking
spec:
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: web
          image: registry.k8s.io/e2e-test-images/agnhost:2.61@sha256:101f3357d1ad890c3090e78ea6c6a47dc5137cbe19836796e13d5dcb2b84d2e6
          args: [netexec, --http-port=8080, --udp-port=-1]
          ports: [{containerPort: 8080}]
          resources: {limits: {memory: 64Mi}}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
---
apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: booking
spec:
  selector: {app: web}
  ports: [{port: 8080}]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
  namespace: booking
spec:
  selector:
    matchLabels: {app: app}
  template:
    metadata:
      labels: {app: app}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: app
          image: registry.k8s.io/e2e-test-images/agnhost:2.61@sha256:101f3357d1ad890c3090e78ea6c6a47dc5137cbe19836796e13d5dcb2b84d2e6
          args: [netexec, --http-port=8080, --udp-port=-1]
          ports: [{containerPort: 8080}]
          resources: {limits: {memory: 64Mi}}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
---
apiVersion: v1
kind: Service
metadata:
  name: app
  namespace: booking
spec:
  selector: {app: app}
  ports: [{port: 8080}]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: database
  namespace: booking
spec:
  selector:
    matchLabels: {app: database}
  template:
    metadata:
      labels: {app: database}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: database
          image: registry.k8s.io/e2e-test-images/agnhost:2.61@sha256:101f3357d1ad890c3090e78ea6c6a47dc5137cbe19836796e13d5dcb2b84d2e6
          args: [netexec, --http-port=5432, --udp-port=-1]
          ports: [{containerPort: 5432}]
          resources: {limits: {memory: 64Mi}}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
---
apiVersion: v1
kind: Service
metadata:
  name: database
  namespace: booking
spec:
  selector: {app: database}
  ports: [{port: 5432}]
---
apiVersion: v1
kind: Secret
metadata:
  name: database-login
  namespace: booking
stringData:
  note: invented-for-the-lab
```

</details>

<details>
<summary>One possible answer: the rights</summary>

<!-- file: booking/20-release.yaml -->

```yaml
# The account of the release pipeline. It puts new versions into the namespace.
apiVersion: v1
kind: ServiceAccount
metadata:
  name: release
  namespace: booking
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: release
  namespace: booking
rules:
  - apiGroups: [apps]
    resources: [deployments]
    verbs: [get, list, watch, create, update, patch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: release
  namespace: booking
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: release
subjects:
  - kind: ServiceAccount
    name: release
    namespace: booking
```

</details>

<details>
<summary>One possible answer: the network</summary>

<!-- file: booking/30-network.yaml -->

```yaml
# First, nobody talks to anybody. An empty selector means every pod.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: nothing-by-default
  namespace: booking
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
---
# Everybody may ask for names. Without this, "app.booking" cannot be found.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: names
  namespace: booking
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector:
            matchLabels: {kubernetes.io/metadata.name: kube-system}
          podSelector:
            matchLabels: {k8s-app: kube-dns}
      ports:
        - {port: 53, protocol: UDP}
        - {port: 53, protocol: TCP}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web
  namespace: booking
spec:
  podSelector:
    matchLabels: {app: web}
  policyTypes: [Egress]
  egress:
    - to: [{podSelector: {matchLabels: {app: app}}}]
      ports: [{port: 8080}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: app
  namespace: booking
spec:
  podSelector:
    matchLabels: {app: app}
  policyTypes: [Ingress, Egress]
  ingress:
    - from: [{podSelector: {matchLabels: {app: web}}}]
      ports: [{port: 8080}]
  egress:
    - to: [{podSelector: {matchLabels: {app: database}}}]
      ports: [{port: 5432}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: database
  namespace: booking
spec:
  podSelector:
    matchLabels: {app: database}
  policyTypes: [Ingress]
  ingress:
    - from: [{podSelector: {matchLabels: {app: app}}}]
      ports: [{port: 5432}]
```

</details>

<!-- run: docker kind kubectl conftest -->

```bash
conftest test --no-color --policy policy booking | grep -c '^FAIL'
kubectl apply -f booking > apply.log 2>&1 || cat apply.log
python check_cluster.py checks.json
```

<!-- output -->

```text
0
ok   all three parts are running
ok   the web page reaches the app
ok   the app reaches the database
ok   the web page does not reach the database
ok   visitors do not reach the app
ok   the app does not reach others
ok   a release may change a deployment
FAIL a release may not read secrets: it may
FAIL a release may not give rights: it may
FAIL a release may not change other teams: it may
ok   no container holds a key for Kubernetes
ok   a privileged container is refused
9 of 12 checks pass.
```

Read `apply.log`. If the label and the pods changed together, it holds a warning: `existing pods in namespace "booking" violate the new PodSecurity enforce level`. The cluster does not stop pods that already run. They were replaced a moment later, because you changed them too.

**4. Three checks still fail, although the file is right.** Think before you open the answer.

<details>
<summary>Why, and what to do</summary>

`kubectl apply` creates and changes objects. It does **not** remove what you deleted from the file. The old binding still gives the release account the whole cluster. Rights add up, and no small role takes a large one away.

</details>

<!-- run: docker kind kubectl -->

```bash
kubectl delete clusterrolebinding booking-release
python check_cluster.py checks.json | tail -n 1
```

<!-- output -->

```text
clusterrolebinding.rbac.authorization.k8s.io "booking-release" deleted
12 of 12 checks pass.
```

**Answer in your notes:** the release account may not read secrets. But it may change a deployment. How could it still get the text of `database-login`? What would stop it?

## Part 4: a gate at the door

Your policy from part 1 runs in the pipeline. Someone with `kubectl` walks around it. A [ValidatingAdmissionPolicy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/) is checked by the cluster itself, for everybody.

**1. Install the first version and try it.** The cluster only pretends to create the pods:

<!-- run: docker kind kubectl -->

```bash
kubectl apply -f admission > /dev/null
sleep 10
python check_policy.py cluster cases/pods
```

<!-- output -->

```text
FAIL bad-first-container: accepted
FAIL bad-no-digest: accepted
FAIL bad-no-memory-limit: accepted
FAIL bad-other-registry: accepted
FAIL bad-second-container: accepted
FAIL bad-similar-registry: accepted
FAIL bad-writable: accepted
ok   good-first-container
ok   good-pod
2 of 9 cases end well.
```

**2. Repair `admission/images.yaml`** until all nine cases end well. The language is [CEL](https://kubernetes.io/docs/reference/using-api/cel/), and the holes are partly the ones from part 1. Read the words `Ignore`, `Warn` and `matchLabels` with suspicion:

- What happens if the rule itself has an error?
- What does the cluster do when a rule says no?
- Which namespaces does it cover, and what about one that is created tomorrow?

<details>
<summary>One possible policy</summary>

<!-- file: admission/images.yaml -->

```yaml
# The rules from policy/, but at the door of the cluster.
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: safe-containers
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: [v1]
        operations: [CREATE, UPDATE]
        # The second one is for "kubectl debug", which adds a container later.
        resources: [pods, pods/ephemeralcontainers]
  variables:
    - name: containers
      expression: object.spec.containers + object.spec.?initContainers.orValue([])
    - name: images
      expression: >-
        variables.containers.map(c, c.image) +
        object.spec.?ephemeralContainers.orValue([]).map(c, c.image)
  validations:
    - expression: variables.images.all(i, i.startsWith('registry.k8s.io/'))
      message: an image comes from another registry
    - expression: variables.images.all(i, i.matches('@sha256:[0-9a-f]{64}$'))
      message: an image has no digest
    - expression: variables.containers.all(c, has(c.resources.limits) && 'memory' in c.resources.limits)
      message: a container has no limit for memory
    - expression: variables.containers.all(c, c.?securityContext.?readOnlyRootFilesystem.orValue(false))
      message: a container can change its own files
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: safe-containers
spec:
  policyName: safe-containers
  validationActions: [Deny]
  matchResources:
    # Every namespace, also a new one, except those of the cluster itself.
    namespaceSelector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: NotIn
          values: [kube-system, local-path-storage]
```

The namespaces `kube-system` and `local-path-storage` hold parts of the cluster itself, which use other images. An exception is a hole, so decide who may write there.

</details>

<!-- run: docker kind kubectl -->

```bash
kubectl apply -f admission > /dev/null
sleep 10
python check_policy.py cluster cases/pods | tail -n 1
```

<!-- output -->

```text
9 of 9 cases end well.
```

**3. Look at it as a developer.** This deployment has no digest:

<!-- run: docker kind kubectl -->

```bash
kubectl create -f cases/workloads/bad-deployment.yaml
sleep 5
kubectl get deployment case --namespace booking --no-headers | awk '{ print "ready:", $2 }'
kubectl get events --namespace booking --field-selector reason=FailedCreate --output 'jsonpath={.items[0].message}' | grep -o 'denied request.*'
```

<!-- output -->

```text
deployment.apps/case created
ready: 0/1
denied request: an image has no digest
```

The command says "created", and nothing runs. The policy looks at pods, and the pods come later. What would you tell the developers, and which gate gives them the answer earlier?

## Clean up

<!-- run: docker kind kubectl -->

```bash
kind delete cluster --name week16 2> /dev/null
kind get clusters 2>&1
```

<!-- output -->

```text
No kind clusters found.
```

To begin again, run `git restore .` in this folder, and delete the new file `booking/30-network.yaml`. The files `plan.json` and `terraform/lab.tfplan` can hold secrets in real projects. Never commit them.

## Evidence to keep

- Your two Rego policies with their tests, and the output of `check_policy.py`
- The list of what Checkov found and what it missed, with your decisions
- Your hardened manifests and the output of `check_cluster.py`
- Your admission policy, and your notes on the questions

## Further challenges

- Your plan gate does not know IPv6 or IAM roles. Add one of them, with a test.
- Check a **signature** at the door. This needs a program in the cluster that can ask the registry, for example [Kyverno](https://kyverno.io/docs/policy-types/image-validating-policy/) or the [Sigstore policy controller](https://docs.sigstore.dev/policy-controller/overview/). Read what happens when it is down.
- Write the first rule for [Gatekeeper](https://open-policy-agent.github.io/gatekeeper/website/docs/howto/). It uses Rego, but inside an object named `ConstraintTemplate`. A `.rego` file alone means nothing to a cluster.
