# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** A role's identity policy allows `s3:GetObject`. The account's SCP does not mention S3 and has no other allow. What happens?

- A. Allowed, because the identity policy allows it
- B. Denied, because the SCP does not allow it
- C. Allowed, because an SCP only matters if it has a deny
- D. It depends on the bucket's region

**2.** Which statement about a permissions boundary is true?

- A. It grants the permissions it lists
- B. It overrides an explicit deny
- C. It sets the maximum an identity policy can grant
- D. It applies to every user in the account

**3.** A deny statement uses `StringNotEquals` on `aws:RequestedRegion`. The key is missing from the request. Is the condition met?

- A. Yes
- B. No
- C. The request fails with an error
- D. Only if `IfExists` is used

**4.** In Azure, which role lets a user grant themselves Owner on a subscription?

- A. Contributor
- B. Reader
- C. User Access Administrator
- D. Website Contributor

**5.** In Google Cloud, who does `allAuthenticatedUsers` include?

- A. Everyone in your organisation
- B. Everyone in the project
- C. Anyone signed in with a Google account
- D. Only service accounts

## Short answers

**6.** Why does CloudTrail show no `PassRole` event, and what would you look for?

**7.** A tool reports "0 findings, score 100%". What do you ask before you trust it?

## Scenarios

**8.** A GitHub deployment role checks only the `aud` claim. A colleague says it is safe because the token must come from GitHub. Reply in two sentences.

**9.** You find an active key that is 700 days old and was used an hour ago. Give your steps in order.

## Troubleshooting

**10.** A new SCP denies everything outside `eu-west-2`. Soon after, the London team cannot create IAM roles. What happened, and how do you fix it?

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **B.** An SCP sets the maximum. Without an allow in the SCP the request is denied. This is why organisations usually keep `FullAWSAccess` attached and add denies. C is a common belief, and it holds only while such an allow is attached.
2. **C.** A boundary grants nothing. The action must be allowed by both the boundary and the identity policy. It applies only to the user or role it is set on.
3. **A.** Negated operators are true when the key is missing. That makes the deny apply, which is the safe result here. In an allow statement the same behaviour can be dangerous.
4. **C.** It can assign any role, including Owner, to anyone. Contributor can manage resources but cannot assign roles.
5. **C.** It is not limited to your organisation, so treat it as public.
6. PassRole is a permission that is checked during another call, not an API call. Look for the call that received the role, such as `RunInstances` or `CreateFunction`, and read the role in its request parameters.
7. Ask what was checked, how many checks could not run and why, which regions and accounts were covered, and when. Access denied can look like a clean result in a poor tool.
8. A model answer: "GitHub issues tokens to every repository on the platform, including an attacker's, so `aud` alone does not identify us. The trust policy must also match a `sub` that names our organisation and repository."
9. Find the owner and the workload from the last-used data and CloudTrail. Set up a replacement, ideally a role. Move the workload and confirm it works. Deactivate the old key and watch for failures. Then delete it. Deleting first could cause an outage, and deactivating can be undone. If you suspect the key has leaked, treat it as an incident and deactivate it sooner.
10. IAM is a global service, and its requests are handled in `us-east-1`, so the SCP denied them. Exempt the global services you need with `NotAction`, then test on one account before applying it widely. Do not remove the whole region limit.

</details>
