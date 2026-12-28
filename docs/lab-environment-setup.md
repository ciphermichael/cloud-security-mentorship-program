# Lab environment setup

Set up your computer first. Only create a cloud account when a lab needs one.

## Your computer

Everyone needs Git and Python 3.12. The academy's packages are locked and tested for this version.

| System | Commands |
| --- | --- |
| macOS, with [Homebrew](https://brew.sh) | `brew install git python@3.12` |
| Ubuntu 24.04 | `sudo apt update && sudo apt install git python3.12 python3.12-venv` |
| Windows 11 | `wsl --install -d Ubuntu-24.04` in PowerShell as administrator, then restart and use the Ubuntu commands |

Check the result:

```bash
git --version
python3.12 --version
```

Now follow [getting started](getting-started.md). Its commands are tested automatically on Ubuntu 24.04 and were run by hand on macOS. The Windows route has not been tested yet.

### Tools for later weeks

Install these when a week asks for them, using the official instructions:

| Tool | First needed |
| --- | --- |
| [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) | Week 5, optional |
| [Terraform](https://developer.hashicorp.com/terraform/install) 1.11 or later | Week 5, optional. Week 6, required. |
| [Azure CLI](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli) | Optional, for your own Azure tests |
| [Node.js](https://nodejs.org/) 22 or later | Week 10, optional: checks queries with Microsoft's parser |
| [Docker](https://docs.docker.com/get-started/get-docker/) | Week 15 for the container parts, and week 16 for the cluster |
| Semgrep, zizmor and CycloneDX, in an environment of their own | Weeks 13 and 14. The lab guides have the commands. |
| [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.1 or later | Week 15, with Docker |
| [Conftest](https://www.conftest.dev/install/) and [Checkov](https://www.checkov.io/2.Basics/Installing%20Checkov.html) | Week 16 |
| [kind](https://kind.sigs.k8s.io/docs/user/quick-start/#installation) and [kubectl](https://kubernetes.io/docs/tasks/tools/) | Week 16, with Docker |

If your computer cannot run Docker, you can still finish weeks 15 and 16. The guides say which parts you do in writing.

Do not install software by piping a script from the internet into a shell. Download it, check the publisher and the checksum, then run it.

## A safe cloud account

Use a **new, separate account** that holds nothing you care about. Never use an employer's account without written permission.

Complete this list before your first live lab:

- [ ] Give the account's root or first administrator a long, unique password and MFA
- [ ] Do not create an access key for the AWS root user
- [ ] Create a separate identity for daily work, with MFA
- [ ] Set a budget with an email alert at a small amount, such as 5 US dollars
- [ ] Choose one region and stay in it
- [ ] Write down where the billing page is, and check it after every lab

| Provider | Budget guide |
| --- | --- |
| AWS | [AWS Budgets](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html) |
| Azure | [Cost Management budgets](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/tutorial-acm-create-budgets) |
| Google Cloud | [Cloud Billing budgets](https://docs.cloud.google.com/billing/docs/how-to/budgets) |

**A budget alert does not stop spending.** It arrives late and only informs you. The real protection is to destroy resources when you finish.

## Habits for every live lab

1. Confirm which account you are in: `aws sts get-caller-identity`, `az account show` or `gcloud config list`.
2. Read the lab's cost and permissions.
3. Read the Terraform plan before you approve it.
4. Run the cleanup steps, and the command that proves they worked.
5. Check billing the next day.

## If something goes wrong

- **You exposed a credential:** revoke it at once, then follow the [security policy](../SECURITY.md#if-you-commit-a-secret).
- **You see a charge you do not understand:** find the service on the billing page, destroy the resource, then contact the provider's billing support.
- **Terraform lost its state:** list the resources by their `Project = cloud-security-academy` tag and delete them by hand.
