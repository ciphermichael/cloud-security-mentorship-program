# Teaching guide: week 15, DAST and containers

For the mentor. The learner material is in [week 15](../../weeks/week-15-dast-and-containers/README.md).

## What learners should leave with

They ask for permission before they scan, and they ask "may this person see this?" on every page. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do the whole lab yourself, including the container parts.
- Ask who can run Docker. Form pairs, so that everybody sees parts 3 and 4.
- Ask learners to finish theory sections 1 and 2 and lab part 1 up to the scan.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-10 | Four requests to test something, described below |
| 10-35 | Confirm the eight findings together, and then find the two that are missing |
| 35-55 | Pairs repair the booking page |
| 55-80 | The swapped image, described below |
| 80-90 | Each learner says what a green scan does not mean |

## Activity: four requests

Read these aloud. The group says yes, no, or "I need to know more":

1. "Scan our test server. I am the owner, and here is the letter."
2. "Scan my bank. I am a customer."
3. "Our supplier runs this. Just have a quick look."
4. "It is our own application, on a rented cloud platform."

Only the first is a clear yes. The third needs the supplier's permission, and the fourth a look at the rules of the platform.

## Activity: the swapped image

1. Give one learner the role of the registry and two cards with the text "1.0". They look the same.
2. Another learner "deploys 1.0". The registry chooses the card.
3. Write a different number on the back of each card. This is the digest. Repeat.
4. Now ask, "Who says that this number is the right one?" This is the signature.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They believe the word "high" in a report | Ask what the browser does with this answer |
| They repair the test value and not the cause | Change one character in the request |
| They check the access only on one page | Ask for the list of pages with personal data |
| They think a container is a small virtual machine | Ask whose kernel it uses |
| They sign a tag | Let them move the tag, and check again |

## Discussion questions

- Would you publish a scanner's report without checking it, if the customer pays for it?
- Should a scan stop a release automatically?
- Who should hold the key for signing, if we do not sign without a key?

There is no single right answer. Look for reasoning about evidence, harm and responsibility.

## Marking

- Repeat two findings from the report with the learner's own requests. If you cannot repeat them, they are not confirmed.
- Run `check_site.py portal`, and then try one attack that is not in the list, for example another patient's letter with a changed cookie.
- Look for a private key in the submission.
- A learner without Docker must say what was not built. This costs no marks.
- Always hold the short discussion in the [rubric](../../weeks/week-15-dast-and-containers/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to add a scan with two signed-in users to `probe.py`, which compares what both can see.
- Ask them to sign in a pipeline of their own without a key, and to check the identity.

## Support for learners who are behind

Let them do parts 1 and 2 with a partner, and only read parts 3 and 4. In the assignment, give them this first test: "Read letter 502 as Mara."
