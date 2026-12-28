# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** A stranger opens a pull request from a fork, and the workflow uses `pull_request`. What does the job get?

- A. All secrets
- B. No secrets, and a token that can only read
- C. The secrets of the stranger
- D. Nothing runs

**2.** Why is `run: echo "${{ github.event.pull_request.title }}"` dangerous?

- A. Titles can be long
- B. The title becomes part of the script before the shell reads it
- C. `echo` is slow
- D. The title is secret

**3.** What does a workflow lockfile protect you from?

- A. Every malicious action
- B. A changed action behind the same tag, also in actions that other actions use
- C. Wrong secrets
- D. Changes to reusable workflows

**4.** A job has `environment: production`. What is in the `sub` claim?

- A. The branch only
- B. The environment, and not the branch
- C. Both
- D. The name of the user

**5.** Which line keeps a gate closed when the scan fails?

- A. `scan || true`
- B. `scan` with `continue-on-error: true`
- C. `scan | tee result.txt`, without `shell: bash`
- D. `scan`

## Short answers

**6.** The check job and the deploy job are in two workflows, and both start on a push to `main`. What is the problem?

**7.** Name two protections that must not be in the workflow file, and say why.

## Scenarios

**8.** A developer wants a comment with test results on pull requests from forks, and proposes `pull_request_target`. What do you answer?

**9.** An advisory says that an action you use was compromised for twelve hours yesterday. You use a tag. What do you do first?

## Troubleshooting

**10.** The deployment fails with `Not authorized to perform sts:AssumeRoleWithWebIdentity`. Name three things to check.

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **B.** That is why strangers' code may run there.
2. **B.** Put the value in `env`, and use it as `"$TITLE"`.
3. **B.** It keeps out changed code. Whether the first version was good is your decision. Reusable workflows need a full SHA.
4. **B.** The rule about the branch must be in the settings of the environment.
5. **D.** All the others hide the failure.
6. They run at the same time, and the deployment does not wait for the check. Put both in one workflow with `needs`.
7. Branch rules, required reviews, environment rules, the trust policy in the cloud. Someone who can push a branch can change the file on it, but not these settings.
8. The run would have secrets and a token that can write. Let the test run with `pull_request`. If the comment is really needed, use a second, privileged workflow that never runs the stranger's code and treats the result as untrusted data. Often a normal check result is enough.
9. Find out which runs used it in that time, and which secrets and roles they could reach. Treat those as stolen: revoke them all at once, and look in the logs for their use. Then fix the version to a commit that is known to be good.
10. Whether the job has `id-token: write`. Whether `sub` in the trust policy is exactly the one that the job sends, including the new format with IDs, or the environment instead of the branch. Whether the audience is `sts.amazonaws.com`, and the provider exists in this account.

</details>
