# Teaching guide: week 13, secure SDLC and CI/CD

For the mentor. The learner material is in [week 13](../../weeks/week-13-secure-sdlc-and-cicd/README.md).

## What learners should leave with

They ask what a job can reach before they ask what it scans, and they test a gate with a change that must be stopped. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do the whole lab yourself, from an empty `.venv-scanners`.
- Ask learners to finish theory sections 1 and 2 and to write the threat model of lab part 1, without running the simulator.
- Check the GitHub changelog for changes since 28 December 2026. This area moves quickly.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-20 | Compare the threat models, then run the simulator for the first time together |
| 20-35 | The title, described below |
| 35-65 | Pairs repair the gate and the event for pull requests |
| 65-80 | The other door, described below |
| 80-90 | Each learner names one gate at work or in a project that has never been tested |

## Activity: the title

1. Write `echo "Checking TITLE"` on the board.
2. Ask a learner for a title. Replace the word by hand, exactly as GitHub does.
3. Then use the title from `scenarios.json`. Let the group say what the shell reads.
4. Repeat with `echo "$TITLE"`. Ask why nothing happens now.

## Activity: the other door

Give one learner a stolen employee account. They may push branches, and they may not merge. The others have a perfect workflow on `main`. Ask the first learner for a way to production. When they find "I bring my own workflow", ask the group which protection is **not** in the repository.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They change ten lines at once | One scenario at a time, with a run after each |
| They think that a SHA proves that an action is good | Ask who read the code at that commit |
| They write `ref:refs/heads/main` in the trust and use an environment | Let them read the refused `sub` in the output |
| They block the good change | Point at the first scenario |
| YAML indentation | Compare with a working job, side by side |

## Discussion questions

- Who should own the pipeline: developers, operations or security?
- How long may an exception to a gate last?
- Is a security scanner in the pipeline always a gain, if it can be attacked itself?

There is no single right answer. Look for reasoning about reach, cost and responsibility.

## Marking

- Run the learner's folder with the simulator and with zizmor. Then run their own scenarios against the original pipeline: they must fail there.
- Check two of the commits on GitHub.
- Read the workflow for a gate that works only because of the test data.
- The advice must name the settings outside the file. If it does not, ask about the learner's answer to "the other door".
- Always hold the short discussion in the [rubric](../../weeks/week-13-secure-sdlc-and-cicd/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to attack the simulator: which harmful workflow gets 9 of 9?
- Ask them to describe a pipeline in which even two stolen accounts are not enough.

## Support for learners who are behind

Let them repair the gate, the event and the title first. Give them the trust policy, and ask them to explain it. In the assignment, let them do the threat model with a partner.
