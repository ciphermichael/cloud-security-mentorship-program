# Assignment: the patient portal

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** wants to open a portal, so that patients can read their letters. The supplier says, "We scanned it. Three findings, all low." The IT lead asks you for a second opinion before it goes live. The portal is in `labs/week-15-dast-and-images/portal`. It has faults on purpose, and all people are invented.

You have permission to test this program on your own computer, and nothing else.

## 1. Test it

```bash
cd labs/week-15-dast-and-images
python portal/server.py
```

In a second terminal:

```bash
python probe.py http://127.0.0.1:8015
```

Then test by hand, **before** you read the code or `checks.json`. The following cookies are test accounts:

| Cookie | Person |
| --- | --- |
| `session=session-of-mara` | A patient. Her letter has the number 501. |
| `session=session-of-noel` | A patient |
| `session=session-of-desk` | Reception, a member of staff |

For example: `curl -s -H "Cookie: session=session-of-mara" "http://127.0.0.1:8015/letter?id=501"`

Ask for each page: who may see it, and what happens if somebody else asks? What happens with a strange value? What does the program believe that the browser sends?

Write a report with **confirmed** findings only. Each one has the request, the answer, the harm in one sentence, a risk with your reason, and a proposal.

## 2. Repair it

```bash
python check_site.py portal
```

### Constraints

- All 14 checks pass, and reception and patients can still work.
- Do not change `checks.json`, `probe.py` or the check tools.
- Repair the cause. A filter for one test value is not a repair.
- Add two checks of your own to a copy of `checks.json`. One of them is for a fault that the given checks do not cover.

## 3. Pack it

Write a `Dockerfile` for the portal, so that `check_image.py portal portal:1.0` passes all six checks. Sign the image in a local registry, and show that a swapped image is refused.

If your computer cannot run Docker, write the `Dockerfile` and explain each line and how you would prove it. Say clearly that you have not built it.

## 4. Answer the IT lead

Write one page: may the portal go live? What did the supplier's scan not see, and why? What do you still not know? Name one test that needs a person every time.

## Submission

Add a folder named `week-15` to your portfolio repository, on a branch with a pull request:

```text
week-15/
├── test-report.md
├── portal/
├── my-checks.json
├── check-output.txt
├── image-output.txt
└── advice.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- The report holds only findings that you have confirmed, with requests that a colleague can repeat
- At least one finding concerns access between two patients
- `check_site.py portal` reports 14 of 14 checks
- The image passes all checks, or the report says that it was not built
- The advice says what was not tested
