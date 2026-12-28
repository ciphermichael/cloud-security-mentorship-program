# Assignment: make Harbourline's access safe

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

Harbourline's board has asked for assurance that the contractor's departure left no way in. The platform team also wants a pipeline that can deploy servers and create roles, without the power to make itself an administrator.

You have three deliverables. The audience for the second is the head of engineering, who is technical but does not know IAM in detail.

## 1. Fix the deployment policies

The folder `labs/week-05-iam/assignment` holds a policy for the pipeline (`identity.json`) and an SCP for the account (`scp.json`). The requests describe what must work and what must not. At the start, 6 of 10 decisions are correct.

Edit the two policies until this reports 10 of 10:

```bash
cd labs/week-05-iam
python evaluate.py assignment
```

### Constraints

- Do not edit `requests.json` or `evaluate.py`.
- Do not use `*` as the action in an allow statement in `identity.json`.
- Do not name a full ARN of one role where a path is the better control.
- Keep the region limit working for every service that is not global.

Reviewers will also test your policies with requests you have not seen.

The model tests one resource for each request. A real `RunInstances` call also needs permission for the image, subnet, network interface, volume and security group. List what you would add before using the policy in AWS.

## 2. Write an access review

Use the sample account report from the lab. Write no more than two pages, containing:

1. A summary in three sentences: how serious it is, what to do today and what is still unknown.
2. Your **top five** risks in order. For each, give the evidence, what an attacker could do, the fix and an owner.
3. The **role chain** you found: who can get in, through which role, and what they then control.
4. One finding where you **disagree** with the tool's severity, with your reason.
5. What was **not assessed**, and what you need to complete it.

For every fix, say what could break and how you would undo it.

## 3. Record one design decision

`ci-deploy` uses an access key that is 731 days old. In one page, compare rotating the key, moving to an EC2 instance role and using GitHub OIDC federation. Choose one, give your reasons and describe the migration without downtime. State one situation in which your choice would be wrong.

## Submission

Put these in a folder named `week-05` in your own portfolio repository:

```text
week-05/
├── identity.json
├── scp.json
├── evaluate-output.txt
├── access-review.md
└── decision-record.md
```

If you work with a mentor, open a pull request and ask for a review. If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- `evaluate.py assignment` reports 10 of 10 with the original requests
- The review names evidence for every risk and separates fact from assumption
- The role chain is correct and complete
- Gaps in the assessment are stated, not hidden
- Every change has a rollback
- No real credentials or account data appear
