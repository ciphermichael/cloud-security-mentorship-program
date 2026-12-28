# Theory: SAST, SCA, secrets and SBOM

Read each section before the lab part named in the [schedule](README.md#schedule). Vendor facts were checked on 28 December 2026.

## 1. What each scanner sees

| Kind | Looks at | Finds well | Cannot see |
| --- | --- | --- | --- |
| **SAST**, static analysis | Your source code | Dangerous patterns, such as SQL built from text | Whether a customer may see this ticket. Settings. The running system. |
| **SCA**, composition analysis | Your dependencies | Versions with published vulnerabilities | Whether you use the faulty part. Faults that nobody has published. |
| **Secret scanning** | Files and Git history | Keys with a known form | Passwords that look like words |
| **DAST**, dynamic testing | The running application | Missing headers, visible errors, some injections | Pages that it does not reach. The line of code. |
| **IaC scanning** | Terraform, Kubernetes files | Open storage, wide rules | What was changed by hand |

The first thing that all of them miss is **logic**. No scanner knows that a customer may cancel only their own booking. The [OWASP Top 10](https://owasp.org/Top10/) begins with broken access control, and that is mostly found by thinking and testing.

```mermaid
flowchart LR
    C[Code] --> S[SAST]
    D[Dependencies] --> A[SCA]
    H[Git history] --> K[Secret scan]
    S --> T[Triage:<br>true? reachable? used?]
    A --> T
    K -->|always act| R[Revoke first]
    T -->|yes| F[Repair]
    T -->|no, or later| E[Written decision<br>with end date]
    F --> G{Gate}
    E --> G
    G -->|valid| X[Release]
    G -->|missing or expired| Z[Stop]
```

Reading the diagram:

- **Decision:** triage comes before the gate. A gate on raw findings stops everything on the first day, and is switched off on the second.
- **Special case:** a real secret needs no triage. Revoke it.
- **Failure:** "the scanner did not run" must stop the release too. No findings and no scan look alike.

## 2. Writing a rule

[Semgrep](https://docs.semgrep.dev/writing-rules/testing-rules) searches code by its structure and not by its text. `subprocess.run(..., shell=True, ...)` also matches when the call is spread over five lines. In a rule, `...` means "anything here", and `$NAME` stands for any one thing.

A simple pattern finds every such call, dangerous or not. **Taint mode** asks a better question: does data go from a **source** to a **sink** without passing a **sanitizer**?

| Part | In our case |
| --- | --- |
| Source | `request.query["name"]`: a stranger writes this |
| Sink | The first argument of `db.execute(...)`: this text is executed |
| Sanitizer | `int(...)`: a number cannot hold SQL |

Two kinds of mistake are possible. A **false positive** reports good code and costs time and trust. A **false negative** misses a fault, and nobody notices. So a rule needs tests for both:

```python
# ruleid: sql-from-request
db.execute(f"SELECT * FROM tickets WHERE name = '{name}'")
# ok: sql-from-request
db.execute("SELECT * FROM tickets WHERE name = ?", (name,))
```

The free version of Semgrep looks at one function at a time, with a little help for calls. If a helper function reads the request itself, the source is out of sight. You will see this in the lab.

## 3. From sixty findings to one decision

For each vulnerability ask, in this order:

1. **Is it used by attackers now?** The [KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of CISA lists vulnerabilities that are known to be exploited.
2. **Is it likely to be used soon?** [EPSS](https://www.first.org/epss/) estimates the probability of exploitation in the next 30 days, from 0 to 1. A low number is not a promise.
3. **Can it be reached in our program?** Do we call that function, with data from outside?
4. **What does the repair cost?** A small upgrade is often cheaper than a discussion.

**CVSS** measures how bad the result could be in general. It knows nothing about your program. "Repair everything above 7" gives you a long list in the wrong order.

### Write the decision down

| Status | Meaning | Needs |
| --- | --- | --- |
| Repaired | The version or code has changed | A test |
| Not affected | The fault cannot do harm **here** | A reason and evidence that a colleague can check |
| Accepted | It can do harm, and we wait | An owner, a reason and an end date |

"Not affected" has a standard form called **VEX**. [OpenVEX](https://openssf.org/projects/openvex/) knows reasons such as `vulnerable_code_not_in_execute_path`. It is a claim about your code today. If the code changes, the claim may become false. This is why "upgrade" beats "argue" when the upgrade is easy.

A risk is accepted by the person who would carry the damage, not by the person who found it. Vulnerabilities that attackers use now should not be accepted at all.

### An example from real life

In September 2023 a fault in **libwebp**, an image library in C, was used against phones and browsers: [CVE-2023-4863](https://www.cve.org/CVERecord?id=CVE-2023-4863). The Python package Pillow carried a copy of libwebp inside. So a program for season tickets that accepts photos had the same hole, although nobody had written "libwebp" anywhere in its files.

## 4. Secrets and the list of parts

### A secret in Git

Deleting the line makes a new commit. The old one still holds the secret, and so does every clone. So the order is:

1. **Revoke** the secret, or replace it. Now the copy is worthless.
2. **Look for use** in the logs since the day of the commit.
3. **Remove the cause:** use a role or a secret store, and scan before the commit.
4. Clean the history only if there is a reason. It is hard, and it does not replace step 1.

[Gitleaks](https://github.com/gitleaks/gitleaks) scans files and history, and GitHub's [push protection](https://docs.github.com/en/code-security/concepts/secret-security/push-protection) stops many known keys before they arrive.

### SBOM

A **software bill of materials** lists the parts of a program. The two usual formats are [CycloneDX](https://cyclonedx.org/specification/overview/) and SPDX. On the day of the next libwebp the question is, "Where do we use it?" With an SBOM for each release you answer in minutes.

An SBOM is only as good as the way it was made:

| Made from | Misses |
| --- | --- |
| `requirements.txt` with direct packages | Packages that your packages need, and C libraries inside them |
| A lock file | C libraries inside packages, the operating system |
| The finished image | Little, but only for this image |

It is a list, and not a judgement. An SBOM does not say whether you are vulnerable, and nobody is safer because a file lies in a folder.

### The scanner is a dependency too

Scanners run in your pipeline with your code. In March 2026 a [scanner itself was compromised](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23). So fix its version with a hash, give it no secrets, and read its advisories. Our own scanner environment holds packages with known vulnerabilities, because the scanners need these old versions. In the lab you decide whether we may do that.

## Key points

- Know what each scanner cannot see. Logic is the largest gap.
- A rule without tests is an opinion.
- Attackers' use first, then reachability, then cost.
- Every exception has a reason, an owner and an end.
- Revoke a secret first. Deleting the line changes nothing.
- An SBOM answers "where do we use it?", if it was made from the right source.
