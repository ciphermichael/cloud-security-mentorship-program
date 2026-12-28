# Week 12: Incident response and safe automation

**Phase 3: Detection and incident response** · [Phase index](../../curriculum/phase-03-detection-response/README.md) · Project 08, planned

You know that an attacker is inside. Now every action has a price: wait, and they take more; act carelessly, and you lose the evidence or stop the business yourself. This week you lead an incident on paper, and you write a playbook that is fast because it is careful.

## Learning objectives

By the end of the week you can:

1. Lead an incident from the first alert to the review, with clear roles and a decision log.
2. Decide what to save before you contain, and when harm is so great that containment comes first.
3. Choose a containment action for a server, a user, a role and an application, and say what it does not stop.
4. Automate a response with a dry run, a scope, an approval, an audit log and a rollback.
5. Test what a playbook does when each of its steps fails.
6. Run a review that improves the system and does not hunt for a guilty person.

## Before you start

- **Knowledge:** Python from [week 3](../week-03-python-security-automation/README.md), IAM from [week 5](../week-05-identity-and-access/README.md), and your timeline from [week 11](../week-11-threat-hunting-and-attack/README.md)
- **Tools:** Git and Python 3.12
- **Accounts:** none
- **Cost:** nothing

## Schedule

Plan for 12 to 14 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: the containment plan | 2.5 h |
| 2 | Theory section 3, then lab part 2: an unsafe playbook | 1 h |
| 3 | Lab part 3: write a safe playbook | 3 h |
| 4 | Theory section 4, then lab part 4: failure and review | 1.5 h |
| 5 | [Assignment](assignment.md) | 4 h |
| 6 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] Your containment plan closes every way in that you found last week
- [ ] `check_playbook.py server respond.py` reports 9 of 9 checks
- [ ] You can explain what your playbook does **not** stop
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

This is the end of phase 3. If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
