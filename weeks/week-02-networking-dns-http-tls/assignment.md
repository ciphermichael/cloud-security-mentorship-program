# Assignment: plan a network and diagnose six faults

Allow about three and a half hours. Finish the [lab](lab-guide.md) first.

## Scenario

Harbourline's old network plan was written in a hurry, and six staff have reported problems with internal services. The operations manager wants a correct plan, and a fault report that a colleague can act on.

## 1. Fix the network plan

The folder `labs/week-02-networking/assignment` holds the requirements (`requirements.json`) and a faulty plan (`plan.json`). At the start, the checker finds nine problems:

```bash
cd labs/week-02-networking
python check_plan.py assignment/plan.json
```

Edit `plan.json` until it reports none.

### Constraints

- Do not edit `requirements.json` or `check_plan.py`.
- Use no more than a quarter of the VPC. The checker enforces this, so that there is room to grow.
- Include only the rules that the listed flows need.

Then write half a page: why you chose each subnet's size and position, and what you would do if the head office grew into the next range.

## 2. Diagnose six reports

Start the services:

```bash
python service.py assignment
```

Leave them running and use a second terminal. Verify TLS with `--cacert certs/ca.pem`.

| Report | Address | What the member of staff said |
| --- | --- | --- |
| 1 | `http://localhost:9001/` | "The booking page is down." |
| 2 | `https://localhost:9002/` | "My browser says the connection is not private. It worked last week." |
| 3 | `https://localhost:9003/` | "Same warning here. Can you just tell me how to skip it?" |
| 4 | `http://localhost:9004/` | "The page never loads. It says too many redirects." |
| 5 | `http://localhost:9005/` | "The reports service is broken." |
| 6 | `http://localhost:9006/` | "The staff page is broken. It wants a password." |

Diagnose from the outside, as you would on a system you did not build. Do not read `service.py` or `certs.py` to find the answers. Reviewers will ask how you found each one.

For each report, write:

1. **The step that failed:** name, connection, TLS or HTTP. If nothing failed, say so.
2. **Evidence:** the command you ran and the lines of output that matter.
3. **Cause:** what you know, and what you can only suspect.
4. **Fix:** what to change, and who would do it.
5. **Proof:** the command that will show it is fixed.
6. **Reply:** one or two sentences to the member of staff, without technical terms.

## 3. Recommend one improvement

In half a page, recommend one change that would have prevented, or found sooner, at least two of these problems. State its cost and one problem it would not solve.

## Submission

Add a folder named `week-02` to your portfolio repository, on a branch with a pull request:

```text
week-02/
├── plan.json
├── plan-check-output.txt
├── plan-reasoning.md
├── fault-report.md
└── improvement.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- `check_plan.py` reports no problems with the original requirements
- Every diagnosis has a command and its output as evidence
- Suspected causes are labelled as suspected
- No fix turns off certificate checks or removes a control that is working
- Each fix has a command that proves it
