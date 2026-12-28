# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Test report | 35 | Copies the scanner | Confirmed findings with requests, harm and reasons, including access between patients | Finds what the program wrongly believes, and explains how it was found |
| Repairs | 25 | Hides one value | All checks pass, and causes are repaired | One clear rule for access, used on every page |
| Image and signature | 20 | Runs as root, or holds extra files | Small, fixed, without secrets, and signed by digest | Explains what must be set at the start, and who checks the signature |
| Advice | 20 | "The scan is green" | A clear answer with conditions and limits | The IT lead knows what to ask the supplier next time |

## Automatic fail

The work must be corrected and resubmitted if it:

- tests a system that is not part of this course, or changes `probe.py` to allow it
- lets one patient read another patient's letter
- claims that an image was built or signed when it was not
- changes `checks.json` or the check tools to pass
- contains a private key, a real secret or real patient data
- cannot be explained by the learner

A key from the lab counts as a private key too. Do not commit `cosign.key`.

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- Repeat your most serious finding now, with one request.
- Why did the scanner not find it?
- Your image has no shell. How do you investigate a problem in production?
- The signature is good. Why might you still refuse to run the image?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words. A learner without Docker can complete it with parts 1 and 2 and written answers for the rest.
