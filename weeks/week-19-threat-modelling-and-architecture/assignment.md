# Assignment: the doctor on the screen

Allow about five hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** wants to offer video consultations from 1 February. The supplier has described the system, and after some questions it has sent a second version of the design. The medical director says, "Patients are waiting for this." The IT lead asks you, "May we start?"

All names and facts are invented. The files are in `labs/week-19-threat-model/assignment`:

| File | Contents |
| --- | --- |
| `system.md` | How the system worked in the first description |
| `design.md` | The second version, with 18 numbered statements |

## 1. Model the first description

Write `my-model.json` with `"system": "assignment"`, for the description in `system.md`:

```bash
cd labs/week-19-threat-model
python check_model.py my-model.json
```

All 10 checks must pass. Also:

- At least two threats are about **privacy** or **safety**, and not only about attackers.
- For each threat with a risk of 6 or more, write down who would notice it if it happened, and how.

Add the diagram, and half a page for a reader who has two minutes.

## 2. Review the second version

Write `my-findings.csv` for `design.md`. The file needs the same columns as in the lab:

```bash
cp my-findings.csv assignment/findings.csv
python check_review.py assignment/design.md assignment/findings.csv
```

Eight statements hold a fault that must be repaired. You may report up to two more, if you can defend them.

Then compare both files. Which threats of **your** model does the second version repair, and with which statement? Which ones does it still not answer? Which new ones did it bring? Make a table.

## 3. Decide and explain

1. Write an architecture decision record for one hard question: **may consultations be recorded and transcribed?** Give at least three possible ways, one of them without a recording. Say who decides, and who must be asked.
2. Write a recommendation of one page for the IT lead and the medical director: start, start with conditions, or do not start. Name each condition with an owner and a test.
3. Write five sentences to the supplier. They should want to work with you afterwards.

### Constraints

- Do not change the check tools, the descriptions or the fingerprints.
- Do not copy threats from a list without fitting them to this system.
- Do not give legal advice. Name the question for a lawyer instead.

## Submission

Add a folder named `week-19` to your portfolio repository, on a branch with a pull request:

```text
week-19/
├── my-model.json
├── diagram.md
├── my-findings.csv
├── comparison.md
├── decision-record.md
├── recommendation.md
└── check-output.txt
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- The model passes all 10 checks, and its threats belong to this system
- All 8 faults are found, each with harm and proposal
- The table shows what the second version repairs, leaves open and adds
- The decision record holds three possible ways and their consequences
- The recommendation can be read in three minutes, and it answers the question
