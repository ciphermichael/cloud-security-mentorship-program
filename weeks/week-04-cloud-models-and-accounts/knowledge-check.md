# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** Who patches the operating system of a virtual machine in the cloud?

- A. The provider
- B. The customer
- C. Both, equally
- D. Nobody, because it is virtual

**2.** Which of these is always the customer's responsibility?

- A. The operating system
- B. Network controls
- C. Identities and data
- D. Physical security

**3.** An SCP at the root of an AWS organisation denies an action. In which account does it have no effect?

- A. The log archive
- B. A sandbox
- C. The management account
- D. None. It applies everywhere.

**4.** In Azure, Maya is Contributor at a management group. You give her Reader on one subscription below it. What can she do there?

- A. Only read
- B. Everything that a Contributor can
- C. Nothing, because the roles conflict
- D. Read, until the Contributor role expires

**5.** Why keep logs in a separate account?

- A. Storage is cheaper
- B. It is required for encryption
- C. Someone who controls a workload account cannot easily erase them
- D. Logs cannot be read in the account that made them

## Short answers

**6.** What does "blast radius" mean? Give one way to reduce it.

**7.** Why should you group accounts by the rules they need and not by department?

## Scenarios

**8.** A manager says, "Our provider is certified, so our application is compliant." Reply in two sentences.

**9.** A start-up with four people asks how many AWS accounts it needs. What would you suggest, and why not one, or twenty?

## Troubleshooting

**10.** You attach an SCP that allows only `eu-west-2` to the Workloads OU. An hour later, a team reports that its deployment fails. What do you check, and what should you have done first?

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **B.** With IaaS the provider's work ends below the operating system.
2. **C.** They stay with the customer in every model. A and B move to the provider in some models, and D always belongs to the provider.
3. **C.** SCPs do not affect the users or roles of the management account. This is the main reason to keep workloads out of it.
4. **B.** Azure adds role assignments together. A smaller role lower down does not reduce one from above.
5. **C.** It also gives investigators one place to look. It works only if the workload accounts cannot change what they have sent.
6. How far the damage spreads when one thing is compromised. Reduce it with separate accounts, narrow permissions or separate networks.
7. Rules attach to groups, so accounts with the same needs belong together. Departments are reorganised often, and each change would move accounts and alter their rules by accident.
8. A model answer: "The certificate covers the provider's part, such as buildings and hardware. We are responsible for our data, access and settings, and an auditor will ask us for evidence of those."
9. Around four or five: management, one for logs and security, production, non-production and perhaps a sandbox. One account puts test mistakes and production data together. Twenty would take more time to run than four people have. A combined log and security account is a reasonable compromise that they can split later.
10. Check the error for an explicit deny from an SCP, the region of the call, and whether the service is global, because global services such as IAM use `us-east-1`. First you should have tested it on one account, looked at which regions and services were in use, told the teams and prepared the rollback.

</details>
