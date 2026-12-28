# Theory: Zero Trust, privileged access and identity threats

Read each section before the lab part named in the [schedule](README.md#schedule). Vendor facts were checked on 28 December 2026.

## 1. What Zero Trust means

In an old network, the wall decides: inside is good, outside is bad. One stolen laptop is then enough for everything. [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) describes the other way: nobody is trusted only because of the place or the network. Each request is decided on its own, with what is known now.

**Zero Trust is not a product.** It is a set of decisions that you can test. If a supplier sells you "Zero Trust", ask which of these sentences it makes true:

| Principle | A test |
| --- | --- |
| The network gives no right | The same request from the office and from a café gets the same answer |
| Each access is decided for a resource | The rota does not open the letters |
| Few rights, for a short time | A right ends without anybody doing something |
| The state of the device counts | An unknown computer does not open customer data |
| Decisions use fresh signals | A disabled account is out within minutes |
| Everything is written down | You can say why a request was allowed |

The [maturity model of CISA](https://www.cisa.gov/zero-trust-maturity-model) helps to plan the way. It has five pillars: identity, devices, networks, applications and workloads, and data. [NIST SP 1800-35](https://csrc.nist.gov/pubs/sp/1800/35/final) shows complete examples.

## 2. A decision that fails closed

```mermaid
flowchart LR
    U[Person and device] -->|request| E[Enforcement point]
    E -->|who, what, how, now| D{Decision}
    I[Identity<br>active? role?] --> D
    V[Device<br>managed? checked?] --> D
    R[Risk<br>of this sign-in] --> D
    D -->|allow| A[One resource]
    D -->|deny, with a reason| L[(Log)]
    D -->|allow, with the facts| L
```

Reading the diagram:

- **Trust boundary:** the enforcement point. There must be no way around it.
- **Decision:** needs facts from three other systems. Each of them can be down.
- **Failure:** if a fact is missing, the answer is no. This is called **fail closed**.

Many programs ask, "Do I know something bad?" If the risk service is silent, they know nothing bad, and they allow. Ask instead, "Do I know that it is good?" The difference is one line of code, and it is the difference between a lock and a sign.

The same trap exists in cloud policies. In AWS, `aws:MultiFactorAuthPresent` is [not present](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html) in requests with long-term access keys. A rule "deny if it is false" does not match when the value is missing. For a denial you need `BoolIfExists`. This key also does not exist for federated users, so there the check of MFA belongs to the identity provider.

Fail closed has a price. If the risk service is down, nobody works. So decide for each resource, before it happens: who may accept this, and is there another way for emergencies?

**Not every second factor is equal.** An attacker can put a false page between the user and the real one, and pass on codes and prompts. A passkey is bound to the address of the real site, so it does not work on a false one. This is why it is called phishing-resistant.

## 3. Powerful rights for a short time

A permanent administrator is a permanent target. **Privileged access management (PAM)** turns "is an administrator" into "may become one":

| Step | Rule | Why |
| --- | --- | --- |
| Ask | With a reason and a time | Somebody will read it later |
| Approve | Another person | One stolen account is not enough |
| Use | On a managed device, and recorded | You can repeat what happened |
| End | By itself | People forget |
| Look back | Each month | Rights that nobody used can go |

[Privileged Identity Management](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure) in Microsoft Entra and [Privileged Access Manager](https://docs.cloud.google.com/iam/docs/pam-overview) in Google Cloud do this. For AWS, IAM Identity Center [names partner products](https://docs.aws.amazon.com/singlesignon/latest/userguide/temporary-elevated-access.html), or you give short sessions.

A role that ended is not always a session that ended. A token that was given out may work until it expires. AWS can [refuse older sessions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html) of a role, and Entra has [continuous access evaluation](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation) for services that support it. Test how long it really takes in your system.

**Emergency access** exists for the day when the normal way is broken. Microsoft [recommends](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access) two or more accounts, with strong keys in safe places, and a test at least every 90 days. Each use raises an alarm. An emergency access that nobody has tested does not exist, and one that raises no alarm is a back door.

## 4. Attacks on identities

| Attack | What you see | What looks the same |
| --- | --- | --- |
| **Push fatigue** ([T1621](https://attack.mitre.org/techniques/T1621/)): prompts until the user says yes | Many refused prompts in minutes, then a success | A phone without signal, over a whole day |
| **Stolen session**: the attacker has the cookie, and needs no password or MFA | The same session on another device | The same phone, first in the home network and then outside |
| **Device code phishing**: the user enters a code for a device of the attacker | A sign-in with a device code from a strange place | A screen in a meeting room |
| **Stolen password** | Two places that nobody can reach in this time | A company VPN with an exit in another country, or a flight |
| **A new key** ([T1098.001](https://attack.mitre.org/techniques/T1098/001/)): a way back in | A new credential for an app | A release pipeline that changes its keys |

A rule is only useful if somebody can work with its alarms. For each rule, ask what **normal** thing looks the same, and which fact tells them apart. Often it is the device, the time between two events, or a list that somebody maintains.

An exception in a rule is a hole that you make on purpose. "Ignore the VPN" is useful, and an attacker who comes through the VPN is now invisible to this rule. Write it down.

The order of the response matters. If you only change the password, a stolen session goes on. First end the sessions, then look for new keys, apps and forwarding rules, and only then give the account back. Everything that changes a system follows the rules of [week 12](../week-12-incident-response-and-safe-automation/README.md): scope, approval and a way back.

Block what nobody needs. If no one uses device codes, [block this flow](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows), and keep an exception for the screens.

## Key points

- Ask what you know to be good, and not what you know to be bad.
- The network is not a reason to say yes.
- Powerful rights have a reason, a second person and an end.
- Test the emergency access, and let it make noise.
- For each alarm, know the innocent twin.
