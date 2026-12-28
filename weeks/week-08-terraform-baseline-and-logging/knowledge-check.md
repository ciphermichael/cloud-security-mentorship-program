# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** A variable is marked `sensitive`. Where can its value still be read?

- A. Nowhere
- B. In the state file and saved plan files
- C. Only in the terminal
- D. Only in the provider's memory

**2.** A plan shows `-/+` beside a database. What will happen?

- A. The database is changed while it runs
- B. A second database is added
- C. The database is deleted and a new, empty one is created
- D. Nothing, because the change is only to the name

**3.** What does log file validation do?

- A. Stops anyone deleting a log file
- B. Encrypts the logs
- C. Checks that the trail is running
- D. Lets you find out that a file was changed or removed

**4.** All your tests pass with a mock provider. What have you shown?

- A. The configuration will deploy
- B. The code says what you intended
- C. The account is secure
- D. The bucket policy is accepted by AWS

**5.** Which subject should the role that applies changes trust?

- A. `repo:harbourline/*`
- B. `repo:harbourline/baseline:*`
- C. `repo:harbourline/baseline:environment:production`
- D. `repo:harbourline/baseline:pull_request`

## Short answers

**6.** Why is a plan in a pull request a security risk, although it changes nothing?

**7.** What does the condition `aws:SourceArn` add to the policy of a log bucket?

## Scenarios

**8.** During an incident, an engineer opens a firewall port by hand and forgets it. The next day someone runs `terraform apply` for another change. What happens, and what should the team do differently?

**9.** An administrator in a workload account has been compromised. Logs go to a bucket in the same account, with a policy that denies deletion. Are the logs safe?

## Troubleshooting

**10.** The pipeline worked for a year. The repository was renamed yesterday, and now AWS answers `Not authorized to perform sts:AssumeRoleWithWebIdentity`. What do you check, and what must you not do?

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **B.** It hides the value on the screen only. Use an ephemeral value, a write-only argument or a secret that Terraform never sees.
2. **C.** "Replace" means delete and create. The data is lost unless you restore it.
3. **D.** It detects. Permissions, Object Lock and a separate account prevent.
4. **B.** A mock accepts any request. Only a deployment in a test account shows that AWS agrees.
5. **C.** It names one repository and one protected environment. The environment also needs protection rules.
6. A plan runs code that nobody has reviewed, with the plan role's access. That code can read what the role can read, such as secrets in the state, and send it elsewhere.
7. CloudTrail serves every AWS customer. The condition accepts requests only when they come from your trail, so nobody else's trail can write to your bucket.
8. If Terraform manages that rule, the plan shows the drift and the apply closes the port, perhaps during the repair. If the port is a separate rule that Terraform does not know, it can stay open unnoticed. The team should run scheduled plans, read the whole plan, and put emergency changes into the code or remove them the same day.
9. No. The administrator can change the bucket policy and then delete, or stop the trail. Move the logs to a separate account, add an SCP against stopping the trail, and consider Object Lock.
10. The trust policy names the old repository. A rename also moves the repository to the subject format with IDs. Compare the `sub` in the token with the policy, and update it to the exact new value. Do not use a wildcard, and do not go back to a stored access key.

</details>
