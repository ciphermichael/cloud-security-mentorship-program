# Assignment: letters to patients

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** has a small program that shows letters to patients, asks partners for results, and lets each clinic write its own template. A supplier wrote it, and nobody has scanned it. The IT lead wants to know what must happen before it goes on the internet. The program is in `labs/week-14-scanning/assignment/app`. It has faults on purpose, and you do not have to start it.

One constraint is real life: an old library of the supplier needs `urllib3` below version 2 until 28 February 2027. The newest version in that line is 1.26.20.

## 1. Read first

Read `letters.py` without a tool and list the faults. Hand in this list as it is, before you use a scanner.

## 2. A rule with tests

Create `assignment/rules/path-from-request.yaml` and `assignment/rules/path-from-request.py`. The rule finds a value from the request that decides which file is opened.

- At least three examples that must be found, and three that must not
- It finds the faults in `read_letter` and `read_letter_of_day`, and accepts `read_letter_by_number` and `read_logo`
- It accepts code that you have repaired

```bash
semgrep --test --metrics off assignment/rules
```

One function in the program is dangerous, and your rule will probably not find it. Name it, and say why.

## 3. Repair and decide

Repair the program and its versions. Write the remaining decisions in `assignment/app/triage.json`:

```bash
semgrep scan --metrics off --quiet --config assignment/rules --json assignment/app > code.json
python gate.py assignment/app --code code.json --today 2026-12-28 --all
```

### Constraints

- Do not change `gate.py` or `advisories.json`.
- Do not switch off a rule and do not use `nosemgrep`.
- Each decision names its own evidence. One sentence for seven different vulnerabilities is not a decision.
- An accepted risk ends no later than the constraint of the supplier.
- `python gate.py ... --draft urllib3` prints the open identifiers. The thinking is yours.

## 4. The pipeline and the report

1. Write `scan.yml`, a GitHub Actions workflow that runs the tests of your rules, the scan, and the gate. Use what you learned in [week 13](../week-13-secure-sdlc-and-cicd/README.md). Say for each step what happens when the **tool** fails, and not the code.
2. Create an SBOM of the repaired program.
3. Write two pages for the IT lead: may it go on the internet, and under which conditions? What was the most serious fault, and why? Which risks are accepted, by whom and until when? What did no scanner find, and what do you recommend for that?

## Submission

Add a folder named `week-14` to your portfolio repository, on a branch with a pull request:

```text
week-14/
├── first-reading.md
├── app/
├── rules/
├── scan.yml
├── sbom.json
├── gate-output.txt
└── report.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. AI tools often write rules that pass their own tests and find nothing else. You must be able to explain every line without help.

## Acceptance criteria

- The tests of your rule pass, and the rule finds the two named faults in the original program
- The gate lets the release go on
- Every decision can be checked by a colleague in five minutes
- The report names at least one fault that no scanner found
