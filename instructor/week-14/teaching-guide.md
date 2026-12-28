# Teaching guide: week 14, SAST, SCA, secrets and SBOM

For the mentor. The learner material is in [week 14](../../weeks/week-14-sast-sca-secrets-and-sbom/README.md).

## What learners should leave with

They read code before they read a report, and they can defend each exception. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do the whole lab yourself. Read `tickets.py` first, without the tool.
- Ask learners to finish theory sections 1 and 2 and to bring their list from the first step of the lab.
- Look up whether a vulnerability in the news this month is in the KEV catalog. Use it as an example.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-15 | Compare the lists from reading with the first scan |
| 15-35 | Write the taint rule together: source, sink, sanitizer |
| 35-65 | The proposal, described below |
| 65-80 | Pairs write one decision and let another pair check it in five minutes |
| 80-90 | Each learner names one fault that no scanner would find in a program they know |

## Activity: the proposal

1. Play the team leader who wants to release today: "We have repaired the famous one. The rest is low."
2. Let the group ask questions. Answer only what they ask.
3. If nobody opens `advisories.json`, ask, "What does the first one on the list say?"
4. Stop when somebody connects the JPEG decoder with `thumbnail()`. Ask how sure they are, and how they could find out.

The aim is not to win against the team leader. It is to offer something better: an upgrade that costs an hour.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| The rule reports everything | Ask which `ok` example fails, and why that code is good |
| They sort by CVSS from habit | Ask what the number knows about our program |
| "Not affected" without evidence | Ask, "Which line shows that?" |
| They trust a green scan | Point `--config` at an empty folder and let them see the result |
| They change the history before revoking the key | Ask who may already have a copy |

## Discussion questions

- Who may accept a risk in a company with ten people?
- Is an SBOM useful if nobody looks at it?
- Should a gate stop a repair for a fault that is being used right now?

There is no single right answer. Look for reasoning about harm, evidence and responsibility.

## Marking

- Run the learner's rule on the original program, and then on the repaired one.
- Read each decision and open the evidence. Two minutes are enough for a good one.
- `ask_partner` and `read_attachment` are easy to forget, because no finding points at them.
- The template function is reachable by clinics. "Not affected" for Jinja needs a very good reason, and an upgrade needs none.
- Always hold the short discussion in the [rubric](../../weeks/week-14-sast-sca-secrets-and-sbom/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to extend the rule to code in two functions, and to measure the false positives on a larger open source project.
- Ask them to turn their decisions into an OpenVEX document.

## Support for learners who are behind

Give them the taint rule for SQL, and let them write only the tests. In the assignment, let them repair two functions and write three decisions first.
