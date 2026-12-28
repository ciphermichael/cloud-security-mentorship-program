# Security policy

## Report a vulnerability

Use GitHub's [private vulnerability reporting](https://github.com/ciphermichael/cloud-security-mentorship-program/security/advisories/new). Please do not open a public issue for a vulnerability. If that page is not available, contact the maintainer through their [GitHub profile](https://github.com/ciphermichael) and ask for a private channel, without giving details.

Include the file, the steps to reproduce it and the possible impact. Do not include real credentials or data. We aim to reply within seven days.

## What counts

We want to hear about:

- code or policies here that would put a learner at risk
- a lab that exposes a system or spends money without a warning
- a secret committed by mistake
- a compromised dependency or GitHub Action

Some material is insecure on purpose, such as the starting policies in `labs/`. These files say so. The [`legacy/`](legacy/README.md) folder has [known faults](docs/repository-audit.md) and is being replaced.

## Safe use of this material

- Test only systems that you own or have **written permission** to test. Unauthorised testing can be a crime.
- Use a separate cloud account that has no real data, with a budget alert.
- Never commit credentials, snapshots or reports from a real account.
- Destroy lab resources when you finish.

## If you commit a secret

1. **Revoke it first.** Deleting the file is not enough, because the secret stays in Git history and may already have been copied.
2. Check the provider's logs for use you do not recognise.
3. Then remove it from the repository.
