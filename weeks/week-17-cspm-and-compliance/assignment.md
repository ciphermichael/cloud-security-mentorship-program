# Assignment: five controls for the auditor

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** wants to work with a hospital. The hospital's auditor asks for evidence on five controls. The IT department has collected files and says, "Everything is fine, the backup report is green." The IT lead asks you to put the evidence together, before the auditor does it for them.

The files are in `labs/week-17-posture/assignment`. All people and systems are invented. The day of the assessment is **28 December 2026**.

| File | Contents |
| --- | --- |
| `controls.md` | The five controls, and what belongs to the population of each |
| `evidence/` | The files of the IT department, with a short description in `README.txt` |
| `exceptions.json` | Three exceptions that somebody has asked for |
| `pack-template.json` | The form of your pack, with one empty control |

## 1. Assess

For each control, find the population, what fails and what is missing. Do this with a small script or by hand, but write down each step, so that a colleague gets the same result.

Read slowly. Two people have the same name, one person has not left yet, and a backup is not a restore.

## 2. Build the pack

Copy the template to a folder of your own, and complete it for all five controls:

- `evidence`: each file that is needed to repeat the result, with its SHA-256 checksum. Use `shasum -a 256 FILE` on macOS or `sha256sum FILE` on Linux.
- `statement`: what the evidence shows, in one or two sentences, with numbers
- `limits`: what it does **not** show
- `owner`, `next_step` and `due` for everything that does not pass

Decide on the three exceptions. An accepted exception does not change the status of its control. Then count `score` and `coverage` as in the lab.

```bash
cd labs/week-17-posture
python check_pack.py my-pack/pack.json
```

### Constraints

- All nine parts are ready.
- Do not change the evidence, the fingerprints or the check tool.
- Do not write that the clinic "is compliant" or "is certified".
- Do not copy more personal data into your report than the reader needs.

## 3. Write the cover letter

Write one page to the auditor. It holds the scope, the day, the score **with** the coverage, the three most important open points in the order of their risk, and what you could not see. Write a second paragraph for the IT lead: which finding must be handled **today**, and why?

## 4. Map and doubt

Map each control to one reference of ISO/IEC 27001:2022 and one of NIST CSF 2.0. For two of them, name what the auditor will probably also ask for.

## Submission

Add a folder named `week-17` to your portfolio repository, on a branch with a pull request:

```text
week-17/
├── pack.json
├── method.md
├── check-output.txt
├── letter.md
└── mapping.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- `check_pack.py` reports 9 of 9 parts
- A colleague can repeat each result with `method.md`
- Each control says what its evidence does not show
- The letter names the coverage and the gap
- One finding is marked as urgent, with a reason
