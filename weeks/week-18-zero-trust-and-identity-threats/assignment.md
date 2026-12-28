# Assignment: who may open the letters?

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** has grown. Doctors work from home, the reception shares computers, and a supplier repairs the portal from another country. Until now, everything was allowed inside the clinic's network. The IT lead wants a design that does not depend on the building. Also, somebody noticed a strange sign-in before Christmas.

All people and data are invented. The files are in `labs/week-18-zero-trust/assignment`.

| Resource | Who does what | Agreed limits |
| --- | --- | --- |
| `letters` | Nurses and doctors `read`. Only doctors `write`. | Passkey, managed device, two hours, low risk |
| `rota` | Nurses, doctors and the desk `read`. The desk may `write`. | Any second factor, any device, twelve hours, at most medium risk |
| `supplier-console` | The `supplier` may `operate` it | Passkey, managed device, 30 minutes, low risk |

The role names are `nurse`, `doctor`, `desk` and `supplier`. A device check is good for 24 hours.

## 1. Write the policy

Write `my-policy.json` for the clinic, and test it with **your** program from the lab:

```bash
cd labs/week-18-zero-trust
python check_access.py access.py --policy my-policy.json --requests assignment/requests.json
```

All 16 decisions must be right. Then add four requests of your own to a copy of the file. At least two of them have a missing value.

## 2. Design the powerful access

Two people can administer the portal, and at the moment they always do. The supplier has a permanent administrator account. Write two pages:

- Which roles are needed, who may ask, who may approve, and for how long?
- What happens at three o'clock at night, when the approver sleeps?
- How do you stop the access of the supplier on the last day of the contract?
- What is written down, where, and who cannot change it?
- Which **normal** system would you use for this, and what does it cost to run it?

Draw the flow as a diagram with a trust boundary.

## 3. Investigate

Run your rules on the sign-ins of the clinic:

```bash
python check_detect.py detect.py assignment/signins
```

Your rules should find three attacks without a false alarm. If they do not, improve the **rule**, and check that the lab still works. Then read the data beyond the alarms, and write a report of one page:

1. What happened, in the order of time, with the numbers of the events?
2. How do the three alarms belong together? What do you **know**, and what do you only suppose?
3. There was also an attempt without success. What do you do with it?
4. What do you do in the first hour, in which order, and who agrees to each step?

### Constraints

- Do not change the check tools, the requests or the sign-ins.
- Do not write names of people into rules or policies.
- Deny if something is not known. Name one place where this can hurt patients, and what you propose for it.

## Submission

Add a folder named `week-18` to your portfolio repository, on a branch with a pull request:

```text
week-18/
├── access.py
├── my-policy.json
├── my-requests.json
├── detect.py
├── check-output.txt
├── privileged-access.md
└── investigation.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- All 16 decisions are right, and four own requests are tested
- Three attacks are found without a false alarm, and the lab still gives five
- The access design has an end, a second person, an emergency way and a log
- The report separates facts from guesses
- The order of the first hour is explained
