# Assignment: design an organisation for a clinic group

Allow about three and a half hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** is a fictional group of twelve health clinics with 180 staff, an IT team of six and no security specialist. It runs three systems on AWS:

| System | What it does | Data |
| --- | --- | --- |
| Appointments | Patients book visits online | Names, contact details, visit times |
| Patient records | Doctors read and write notes | Health records |
| Website | Public information | None that is private |

A research lead also uses an account to try new ideas. Everything grew without a plan. The director has read about a clinic that lost its records to an attacker and asks whether Larkfield is safe.

## 1. Repair the design

The files are in `labs/week-04-cloud-models/assignment`. At the start, the checker finds 17 problems:

```bash
cd labs/week-04-cloud-models
python check_org.py assignment
```

Edit `design.json` until it finds none.

### Constraints

- Do not edit `requirements.json` or `check_org.py`.
- Every account has a named role as its owner and a realistic budget.
- Do not add an account that you cannot justify. A team of six must be able to run this.

## 2. Justify it

Write no more than two pages for the IT lead:

1. A **diagram** of your design with its trust boundaries.
2. **Three decisions** that you made and the alternative that you rejected for each.
3. The **guardrails**: what each stops, what it could break, and how you would test it.
4. **What an attacker could still do** if they took over the website's production account. Then the same for a laptop that belongs to someone in the IT team.
5. The **order of work** for the first 90 days, with a way back for each risky step.

## 3. Divide the responsibility

Larkfield is choosing between running the records system on virtual machines and buying it as SaaS. In one page:

- complete a responsibility table for both choices, with a person or team at Larkfield for each customer task
- name two security tasks that SaaS removes and two that it does not
- list three questions to ask the SaaS supplier before signing

Do not give legal advice. If a law may apply, say so and name who should confirm it.

## 4. Transfer it

In half a page, explain how the design would change in Azure **or** Google Cloud. Include one thing that would become dangerous if you copied the AWS design without thinking.

## 5. Tell the director

Answer the director's question, "Are we safe?", in no more than 120 words without technical terms.

## Submission

Add a folder named `week-04` to your portfolio repository, on a branch with a pull request:

```text
week-04/
├── design.json
├── check-output.txt
├── design-decisions.md
├── responsibility.md
├── second-provider.md
└── director-note.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- `check_org.py assignment` finds no problems with the original requirements
- Each decision names a real alternative and a trade-off
- The remaining risks are stated, not hidden
- Each guardrail has a test and a way back
- Vendor claims link to vendor documentation
