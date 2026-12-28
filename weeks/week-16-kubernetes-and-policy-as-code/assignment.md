# Assignment: the portal moves into a cluster

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** has repaired the patient portal. The supplier has now moved it to Kubernetes and says, "It runs, and the scanner found nothing important." Another customer of the supplier uses the same cluster. The IT lead asks you to make it safe, and to make sure that the next release does not undo your work.

The files are in `labs/week-16-kubernetes/assignment`. They have faults on purpose, and all names are invented. Work only in the practice cluster from the lab, and do not run `terraform apply`.

| The portal needs | Reason |
| --- | --- |
| Front page → letters, port 8080 | Patients read their letters |
| Letters → archive, port 5432 | The letters are stored there |
| Nightly copy → archive, port 5432 | A copy for emergencies |
| Release account: change deployments and cron jobs of the portal | New versions |
| Support account: see pods and read logs of the portal | Help on the telephone |

Nothing else is needed.

## 1. Write the policy

Start with a copy of your Rego policy from the lab, and extend it until all 20 cases end well:

```bash
cd labs/week-16-kubernetes
python check_policy.py pipeline my-policy assignment/cases/pods assignment/cases/workloads
```

The clinic has three rules of its own: each workload names an `owner`, nobody binds `cluster-admin`, and no role holds a star. Add at least three tests of your own, and one more bad case that your first version missed.

## 2. Harden the portal

```bash
kubectl apply -f visitors.yaml -f assignment/portal
python check_cluster.py assignment/checks.json
```

At the start, 7 of 17 checks pass.

### Constraints

- All 17 checks pass, and your own policy accepts the manifests.
- The nightly copy still works, but it does not write to the disk of the server.
- Do not change `checks.json`, the cases, `visitors.yaml` or the check tools.
- Your admission policy ends all cases in `assignment/cases/pods` well, and it also covers a namespace that does not exist yet.

If your computer cannot run Docker, write the manifests and the admission policy, check the manifests with your Rego policy, and explain for each remaining check why you expect it to pass. Say clearly that you have not run them.

## 3. Check the Terraform files

Scan `assignment/terraform` with its `production.tfvars`. Then read the files. Account 111111111111 is the clinic, and 222222222222 is the laboratory that fetches results. The supplier can use the private network 10.30.0.0/24.

Write a policy for the plan that finds **three** faults which let strangers in. Repair the files, and show that the gate is then quiet. Decide on every finding of the scanner: repair it, or close it with a reason.

## 4. Advise the IT lead

Write one page. What could somebody do in the first version who broke into the front page? Which rules are now in the pipeline, which are at the door, and why? What is still open? Name one thing that the release account can still do and that you would not like.

## Submission

Add a folder named `week-16` to your portfolio repository, on a branch with a pull request:

```text
week-16/
├── policy/
├── my-cases/
├── portal/
├── admission/
├── terraform/
├── plan-policy/
├── findings.md
├── check-output.txt
└── advice.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- `check_policy.py` reports 20 of 20 cases for the pipeline and 9 of 9 for the cluster
- `check_cluster.py` reports 17 of 17 checks, or the report says that it was not run
- The plan policy finds three faults in the first version and none in yours
- Each finding of the scanner has a decision
- The advice names something that is still open
