# Teaching guide: week 2, networking, DNS, HTTP and TLS

For the mentor. The learner material is in [week 2](../../weeks/week-02-networking-dns-http-tls/README.md).

## What learners should leave with

They look for the first step that fails instead of guessing, and they never fix a certificate error by turning off the check. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Run lab parts 1, 3, 4 and 5 yourself, and run the assignment services once.
- Ask learners to finish theory sections 1 to 4.
- Do not demonstrate on a public website that you do not own. The local services show everything you need.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-10 | Ask: "A customer says that the site is down. What is your first question?" |
| 10-25 | Draw the path of a request. Learners name a failure and a test for each step. |
| 25-40 | Address planning on a whiteboard: split a `/16` for three tiers in two zones |
| 40-60 | Demonstration: three certificates, described below |
| 60-80 | Pairs read the packet capture and explain the two failed connections |
| 80-90 | Return to the opening question and agree on a checklist |

## Demonstration

1. Start `python service.py lab`. Connect to port 8443 without the lab authority. It fails.
2. Ask whether the certificate is bad. Then add `--cacert` and show that only your trust changed.
3. Connect to 8444 and 8445. Before you show the certificate, ask for theories.
4. Run `curl -k` on 8445. Ask: "If I were attacking this connection, what would you now see that is different?" The answer is nothing.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They think `/24` is larger than `/16` | Say "bits that are fixed". More fixed bits leave fewer addresses. |
| They think that neighbours always join into one block | Write the third part of the address in binary |
| They treat every 4xx code as a fault | Ask what the page is supposed to do for a visitor who has not signed in |
| They mix up refused and timed out | Compare a closed door with a building where nobody answers |
| They say "TLS is broken" | Ask which of the four conditions failed |

## Discussion questions

- Is a private address enough protection for a database?
- A service has been using an expired certificate for a month and nobody noticed. What does that tell you?
- When might you accept a self-signed certificate, and what would you need to do first?

There is no single right answer. Look for reasoning about who could attack, and how anyone would notice.

## Marking

- Run the plan through `check_plan.py`, then ask the learner to explain the position of one subnet. Several different plans are correct.
- In the fault report, look for the difference between a cause that is known and one that is suspected. Some causes cannot be known from the outside.
- Check that no fix weakens a control that is working.
- Ask how they found each answer. A learner who read the source code will usually say so. Mentors with access to the private repository have a marking guide for the six reports.
- Always hold the short discussion in the [rubric](../../weeks/week-02-networking-dns-http-tls/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to add an intermediate authority to `certs.py`, and to show what happens when the server does not send it.
- Ask them to design monitoring that would have found reports 1 and 2 before the staff did.

## Support for learners who are behind

Let them do lab parts 1, 3 and 4 this week, and the fault reports before the plan. They need the address plan before week 6.
