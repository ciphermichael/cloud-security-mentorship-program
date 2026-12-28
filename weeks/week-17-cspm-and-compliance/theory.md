# Theory: CSPM and compliance

Read each section before the lab part named in the [schedule](README.md#schedule). Facts about products and standards were checked on 28 December 2026.

## 1. From a question to an answer

**Cloud security posture management (CSPM)** reads the settings of cloud accounts through their APIs and compares them with rules. AWS Security Hub CSPM, Microsoft Defender for Cloud and Google Security Command Center do this, and so does the open tool Prowler.

```mermaid
flowchart LR
    I[Inventory<br>what exists] --> C{Compare}
    A[Cloud accounts] -->|read only| P[Picture<br>what we saw]
    P --> C
    C -->|seen and good| OK[Pass]
    C -->|seen and bad| F[Fail]
    C -->|not seen, old, or refused| N[Not assessed]
    F --> E{Exception<br>valid?}
    E -->|yes| X[Accepted, still visible]
    E -->|no| T[Repair]
```

Reading the diagram:

- **Two inputs:** the inventory comes from another source than the picture. Without it, you cannot notice an account that nobody looked at.
- **Trust boundary:** the tool may only read. A tool that can also change settings is a target.
- **Failure:** the arrow "not seen" is missing in many tools. Then an error looks like a good result.

Five states are enough for nearly every control:

| State | Meaning |
| --- | --- |
| Pass | We looked at everything, and it is good |
| Fail | At least one thing is not good, even if we could not see everything |
| Accepted | It is not good, and somebody took responsibility until a date |
| Not assessed | We cannot say, and we know why |
| Not applicable | We looked, and there is nothing of this kind |

## 2. What a score hides

A score is a fraction. Ask for both numbers, and for what is **not** in them.

- **Coverage:** 100% of two controls is less than 80% of fifty. Always show both.
- **Errors:** if "access denied" gives no finding, a tool without any rights reports a perfect account.
- **Suppressed findings:** AWS writes that Security Hub CSPM ignores suppressed findings when it [calculates a score](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-security-score.html). If somebody suppresses all failed findings of a control, the score can rise, although no setting has changed. So look at the suppressed ones too.
- **Weights:** if many small good things can hide one very bad thing, the number is not useful for a decision. Show the worst open findings beside it.

Test a score with one question: **can it rise when something gets worse, or when we see less?** If so, do not show it to a manager.

A scanner also does not see everything that matters. No setting tells you whether a restore works, or whether a manager reads the access review before signing it.

## 3. Frameworks

A framework is a list of what a good organisation does. A technical control can support several at once:

| Framework | What it is | Who asks for it |
| --- | --- | --- |
| [CIS AWS Foundations Benchmark](https://www.cisecurity.org/benchmark/amazon_web_services) | Exact settings for one cloud | Engineers |
| [NIST CSF 2.0](https://www.nist.gov/cyberframework) | Outcomes in six functions: Govern, Identify, Protect, Detect, Respond, Recover | Management |
| ISO/IEC 27001:2022 | A management system for security. Annex A lists 93 controls. | Customers. A company can be certified. |
| [PCI DSS 4.0.1](https://www.pcisecuritystandards.org/document_library/) | Rules for systems with card data | Card companies, by contract |

**Look at the version.** CIS has published version 7.1.0 for AWS, while [Security Hub CSPM](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html) supports up to 5.0.0. "We pass CIS" without a number says little. Old lists still speak of 114 controls in ISO 27001. That was the edition of 2013.

**What a mapping proves:** this control helps with that requirement. It does **not** prove that the requirement is met. ISO A.8.15 also asks what is logged, who reads it and how it is protected. A green light for CloudTrail is a small part of this.

Two more traps:

- **Scope:** a certificate counts for the systems that it names. Ask whether yours is one of them.
- **Inherited controls:** a provider's report covers the provider's part. You know the border from [week 4](../week-04-cloud-models-and-accounts/theory.md).

Words matter. You assess and collect evidence. Only an accredited body certifies, and only an auditor gives an audit opinion.

## 4. Evidence and exceptions

Evidence is good if another person can use it to reach the **same result without you**:

| Question | Example |
| --- | --- |
| Where is it from, and who collected it? | API, account, role, command |
| When, and for which time? | One day, or the whole quarter |
| For how many things? | 5 of 5 systems. A sample needs a reason. |
| Is it still the same file? | A SHA-256 checksum, kept in another place |
| What does it not show? | "This is a setting. It does not show that somebody reads the logs." |

A screenshot shows one moment and one screen. A saved answer of an API with its time is better, because a program can check it again next month.

Be careful with what you collect. Evidence often holds names, and it always shows weaknesses. Collect little, restrict who can read it, and set a day to delete it.

**An exception is a decision and not a hiding place.** It needs a reason, an owner who carries the risk, another person who approves it, and an end. It stays visible in every report. A gap is not a risk that somebody can accept, because nobody knows yet what is there.

AWS Audit Manager, a service that collects evidence, [is closed to new customers](https://docs.aws.amazon.com/audit-manager/latest/userguide/what-is.html). The way of thinking in this week does not depend on a product.

## Key points

- Start from what exists, and not from what the tool found.
- No evidence is not good evidence.
- A score needs a coverage, and must never rise when you see less.
- A mapping shows support, and not fulfilment.
- Write down what your evidence does not show.
