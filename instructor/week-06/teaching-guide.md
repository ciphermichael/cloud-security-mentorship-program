# Teaching guide: week 6, network segmentation and private access

For the mentor. The learner material is in [week 6](../../weeks/week-06-network-segmentation/README.md).

## What learners should leave with

They design from flows, and they can say exactly why something is reachable. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Run lab parts 1 to 4 yourself. The Terraform provider is a large download, so ask learners to run `terraform init` before the session.
- Ask them to finish theory sections 1 to 3.
- Never scan or demonstrate on a network that you do not own.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-10 | Ask: "How would you prove to a customer that your database cannot be reached from the internet?" |
| 10-25 | Learners list the flows of a ticket system. Challenge each one: who needs it, and why? |
| 25-45 | Pairs repair the first four wrong connections in lab part 1 |
| 45-60 | Demonstration: layers, described below |
| 60-75 | Predict the Azure and Google Cloud decisions by show of hands |
| 75-85 | WAF debate: half the group argues for blocking on Monday, half against |
| 85-90 | Return to the opening question |

## Demonstration

1. Begin with the repaired booking design. Give the database a public address. Run the checker: nothing changes.
2. Add the internet route. Still nothing.
3. Open the rule. Now D1 fails. Ask how many mistakes that took, and how many the original design needed.
4. Show the original `admin` group. Ask someone to find the SSH rule by searching for "22".

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They forget the outbound side | Trace a flow with a finger: out of one door, in through another |
| They add outbound rules for answers | Ask what "stateful" means, then remove the rule and test |
| They think "private subnet" is a setting | Ask them to point to what makes it private. It is the route table. |
| They read NSG rules from top to bottom | Have them write the rules on cards and sort them |
| They want to block every WAF match | Ask them to telephone the customer who was blocked |

## Discussion questions

- A database that holds nothing private is open to the internet. Does it matter?
- When is a NAT gateway acceptable?
- Is it better to have one strict firewall at the edge, or many small rules inside?

There is no single right answer. Look for reasoning about damage, effort and what happens on a bad day.

## Marking

- Run the original requests first, then connections of your own. Vary the port, use IPv6 and try each pair of systems that has no flow between them.
- Check the constraints by reading `network.json`. The checker does not enforce them.
- In the report, follow the attack path yourself in the original design. Every step must be possible.
- For the Azure rules, sort them by number and trace three connections by hand.
- Always hold the short discussion in the [rubric](../../weeks/week-06-network-segmentation/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to express the assignment's design in Terraform, with mock tests.
- Ask them to design detection for a new connection that has never been seen before. This prepares them for week 9.

## Support for learners who are behind

Let them do lab parts 1 and 2 this week, and the first two parts of the assignment. Week 8 builds on the Terraform in part 4, so agree a date for it.
