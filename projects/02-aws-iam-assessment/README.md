# Project 02: AWS IAM security assessment

**Maturity: demonstration.** Tests pass against a mock AWS service and synthetic data. It has not been run against a live account. · Used in [week 5](../../weeks/week-05-identity-and-access/README.md)

A read-only command-line tool that collects an AWS account's IAM configuration, checks it for eleven common weaknesses and reports what it found and what it could not check.

## Business problem

Access grows and is rarely removed. Companies need to know which identities could cause serious harm, and to show auditors evidence. Many scripts do this badly: when they are refused access they print "0 findings", which looks like good news. This tool keeps "safe" and "unknown" apart.

## Objectives

- Find risky credentials, policies and trust relationships
- Never report an unread source as a pass
- Produce results that can be repeated and reviewed without AWS access
- Need only five read permissions

## Quick start

From the repository root, with Python 3.12:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.lock
python -m pip install --no-deps --no-build-isolation -e shared/python -e projects/02-aws-iam-assessment
iam-assessment assess projects/02-aws-iam-assessment/data/harbourline-snapshot.json
```

This uses synthetic data and needs no AWS account. The first lines should be:

```text
AWS IAM assessment
Subject: AWS account 111122223333
Score: 67.6%. Coverage: 97.4%. Failed: 0 critical, 7 high, 5 medium, 0 low. INCOMPLETE: some checks could not be assessed.
```

See the [full sample report](data/sample-report.md).

## Architecture

```mermaid
flowchart LR
    subgraph AWS account
        I[IAM] 
        A[Access Analyzer]
    end
    I --> C[collector.py]
    A --> C
    C --> S[(Snapshot file, owner-only)]
    S --> K[checks.py]
    P[policy.py] --> K
    K --> F[Findings]
    F --> R[Console, JSON, Markdown or HTML]
```

- **Components:** `collector.py` is the only module that calls AWS. `checks.py` assesses a snapshot, and `policy.py` reads policy documents. The finding model and reports come from [`shared/python`](../../shared/python/README.md).
- **Trust boundaries:** one lies between AWS and the collector. Another lies between the snapshot and the report, because names inside AWS can be chosen by an attacker.
- **Failure:** each source is read separately. If one is refused, its checks become `NOT_ASSESSED` and the rest continue. If the account cannot be identified, the tool stops.

## Checks

| ID | Check | Severity | Security Hub |
| --- | --- | --- | --- |
| IAM-01 | Root user has MFA | Critical | IAM.9 |
| IAM-02 | Root user has no access key | Critical | IAM.4 |
| IAM-03 | Console users have MFA | High | IAM.5 |
| IAM-04 | Access keys are rotated within 90 days | Medium | IAM.3 |
| IAM-05 | Credentials unused for 45 days are removed | Medium | IAM.22 |
| IAM-06 | Policies do not grant full administration | High | IAM.1 |
| IAM-07 | Administrator access is limited | High for users, Medium for roles | - |
| IAM-08 | Policies do not allow privilege escalation | High | - |
| IAM-09 | Trust in other accounts is controlled | Medium, or Critical if public | - |
| IAM-10 | OIDC trust names the workload | High | - |
| IAM-11 | External access is monitored in each region | High | IAM.28 |

The Security Hub column shows the nearest [control](https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html). Logic and severity can differ. For example, Security Hub rates IAM.5 Medium, and this tool rates it High because a password alone then gives console access.

## Use it on an account

Only assess an account you own or have written permission to assess. The caller needs [these permissions](policies/collector-permissions.json). [Week 5, lab part 4](../../weeks/week-05-identity-and-access/lab-guide.md) sets up a role for it.

```bash
mkdir -p snapshots reports
iam-assessment collect --profile academy-reader --region eu-west-2 --output snapshots/mine.json
iam-assessment assess snapshots/mine.json --format html --output reports/mine.html
```

Repeat `--region` for each region you use. There is no charge for these API calls.

| Option for `assess` | Default | Meaning |
| --- | --- | --- |
| `--format` | `console` | `console`, `json`, `markdown` or `html` |
| `--output` | Screen | Write to a file |
| `--max-key-age` | 90 | Days before a key counts as old |
| `--max-unused` | 45 | Days before a credential counts as unused |
| `--fail-on` | `high` | Lowest severity that gives exit code 1 |

| Exit code | Meaning |
| --- | --- |
| 0 | Every check ran, and nothing failed at or above `--fail-on` |
| 1 | Something failed at or above `--fail-on` |
| 2 | Wrong usage or unreadable input |
| 3 | Nothing serious failed, but some checks could not run |

## Design decisions

| Decision | Reason | Cost |
| --- | --- | --- |
| Collect first, assess later | Repeatable, testable, and reviewable by someone without AWS access | A snapshot is a sensitive file and goes out of date |
| Four result states | Refused access must not look safe | Users must read coverage as well as score |
| Conditions are sent for manual review | Judging every condition wrongly would be worse than asking | More manual work |
| One bulk IAM call | Fewer requests and one consistent view | Large accounts produce large files |

## Threat model

| Threat | Control | Remaining risk |
| --- | --- | --- |
| The tool changes the account | Only read calls, a read-only policy and a test on the policy | The caller may run it with a stronger identity |
| A snapshot or report leaks | Files are readable by their owner only, and Git ignores the folders | The user can still share them |
| A hostile name injects script into a report | All values are escaped, and the HTML forbids scripts | None known |
| Refused access hides a problem | `NOT_ASSESSED`, coverage and exit code 3 | A user may ignore them |
| A tampered snapshot changes the result | None | Collect it yourself if the result matters |

## Testing

```bash
python -m pytest projects/02-aws-iam-assessment
```

Tests cover each check with passing and failing data, refused access, malformed data, all four formats, exit codes and file permissions. The collector is tested with moto, except the Access Analyzer call, which moto does not support and which is tested with a botocore stub.

## Limitations

- It inspects policies one at a time. It does **not** calculate effective access from denies, boundaries, SCPs, RCPs or resource policies, so it can report access that another control blocks.
- It recognises `AdministratorAccess` but does not read other AWS managed policies, such as `IAMFullAccess`.
- Privilege escalation covers 14 IAM actions, not every known path.
- IAM Identity Center users, SAML trust conditions, service-specific credentials and X.509 certificates are out of scope.
- The credential report can be up to four hours old.
- The score counts every result equally. It is not a measure of risk.

## Remediation

1. Confirm the finding and find the owner.
2. Record the current policy or setting so that you can restore it.
3. Test the change in a non-production account.
4. Prefer actions you can undo. For example, deactivate a key before deleting it.
5. Assess again and keep both reports as evidence.

For common errors, see the [week 5 troubleshooting guide](../../weeks/week-05-identity-and-access/troubleshooting.md).

## Cleanup

The tool creates nothing in AWS except the credential report that IAM generates. Delete the `snapshots/` and `reports/` folders when you finish.

## Future improvements

- Read all attached AWS managed policies
- Use IAM Access Analyzer policy validation
- Compare two snapshots and show what changed

## Discussing this project in an interview

Be ready to answer these with your own evidence:

- Why did you separate collection from assessment?
- How does the tool behave when access is refused, and how did you test it?
- Give an example of a false positive it can produce. How would you reduce it?
- What would have to be true before you ran this across 200 accounts?

Describe what you built and tested. Do not claim it protected a real company unless it did.
