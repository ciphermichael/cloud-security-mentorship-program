# Teaching guide: week 16, Kubernetes and policy as code

For the mentor. The learner material is in [week 16](../../weeks/week-16-kubernetes-and-policy-as-code/README.md).

## What learners should leave with

They test a rule with something that must be refused, and they ask "how could I walk around this?" If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do the whole lab yourself, including the cluster.
- Ask who can run Docker with 4 GB of memory. Form pairs, so that everybody sees parts 3 and 4.
- Ask learners to finish theory section 1 and lab part 1 up to the first list of cases.
- Learners who are new to Kubernetes need four words first: pod, deployment, namespace, service. Use ten minutes for them.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-15 | Walk around the rule, described below |
| 15-35 | Pairs repair the Rego policy |
| 35-45 | Read the Terraform files together, without a scanner |
| 45-70 | Harden the network of the booking system |
| 70-85 | The old binding, described below |
| 85-90 | Each learner names one rule for the pipeline and one for the door |

## Activity: walk around the rule

Write on the board: "Every deployment must use an image from registry.k8s.io." Ask for ways around it. Collect at least five, for example a cron job, a list, a similar name, a first container, or a debug container. Then ask for a better sentence. It begins with "every container".

## Activity: the old binding

1. A learner corrects the rights in the file and applies it. The check still says "it may".
2. Let the group guess for three minutes. Do not help.
3. Show `kubectl get clusterrolebindings --output wide`.
4. Ask, "Who in your company would have noticed this, and when?"

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They read a Rego rule from top to bottom, like a program | Ask, "For which container is every line true?" |
| They do not understand "undefined" | Remove the limit from a case, and let them predict the result |
| They forget one side of a connection | Let one person play `web` and another play `app`. Both must agree. |
| They forget DNS | Ask how `web` finds the number of `app` |
| They give up on the messages of Pod Security | Read one message aloud. It names the field. |
| They copy the admission policy and leave `Warn` | Ask them to show a refusal |

## Discussion questions

- Should a rule at the door fail open or closed, if a hospital depends on the cluster?
- Who may grant an exception, and for how long?
- Is a cluster with two customers a good idea?

There is no single right answer. Look for reasoning about risk, evidence and responsibility.

## Marking

- Run both policies against the hidden cases in the private repository.
- Look for the old `ClusterRoleBinding`. The checks find it, and learners like to delete the check.
- Ask how the nightly copy was changed. A copy on a volume in the same cluster is acceptable. Ask what happens if the cluster is lost.
- A learner without Docker must say what was not run. This costs no marks.
- Always hold the short discussion in the [rubric](../../weeks/week-16-kubernetes-and-policy-as-code/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to check a signature at the door with Kyverno, and to show what happens when it is down.
- Ask them to add a rule against secrets in environment variables, with cases for both gates.

## Support for learners who are behind

Let them do parts 1 and 2, and watch parts 3 and 4 with a partner. In the assignment, give them the file with the network rules and ask them to explain each one.
