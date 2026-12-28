# Week 2: Networking, DNS, HTTP and TLS

**Phase 1: Technical and cloud foundations** · [Phase index](../../curriculum/phase-01-foundations/README.md)

Cloud networks are built from the same parts as any other: addresses, routes, names, ports and certificates. Most "the application is down" reports are a fault in one of them, and so are many security gaps. This week you learn to find which one, with evidence.

## Learning objectives

By the end of the week you can:

1. Trace a request from a browser to a server and name each step.
2. Divide an address range into subnets that do not overlap and have room to grow.
3. Diagnose DNS, connection, TLS and HTTP faults with command-line tools.
4. Read a certificate and explain why a client rejects it.
5. Read a packet capture and show what is exposed without encryption.
6. Tell a closed port from a filtered one, and explain what each suggests.

## Before you start

- **Knowledge:** the command line from [week 1](../week-01-linux-git-and-lab-setup/README.md)
- **Tools:** Git, Python 3.12, `curl`, `openssl`, `dig` and `tcpdump`. The [lab](lab-guide.md#setup) shows how to install them.
- **Accounts:** none
- **Cost:** nothing

## Schedule

Plan for 11 to 13 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: addresses | 2.5 h |
| 2 | Theory sections 3 and 4, then lab parts 2 and 3: DNS and HTTP | 2.5 h |
| 3 | Theory section 5, then lab part 4: TLS | 1.5 h |
| 4 | Theory section 6, then lab part 5: packet capture | 1.5 h |
| 5 | [Assignment](assignment.md) | 3.5 h |
| 6 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] You can split a range into subnets and say how many addresses are usable in AWS
- [ ] You can explain why each of the three lab certificates is accepted or rejected
- [ ] You have recovered a password from an unencrypted capture
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
