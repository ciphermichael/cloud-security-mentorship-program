# Theory: Kubernetes, IaC scanning and policy as code

Read each section before the lab part named in the [schedule](README.md#schedule). Vendor facts were checked on 28 December 2026, when the supported versions of Kubernetes were 1.36 to 1.38.

## 1. Rules as code

"Images need a digest" on a wiki page is a wish. As code, it is a rule: a program decides, always in the same way, and a change to the rule is reviewed like any other change.

```mermaid
flowchart LR
    D[Developer] --> P[Pipeline]
    P --> G1{Gate 1<br>Rego on files}
    G1 -->|refused, early| D
    G1 -->|accepted| K[Cluster API]
    X[Someone with kubectl] --> K
    K --> G2{Gate 2<br>admission policy}
    G2 -->|refused| N[Nothing starts]
    G2 -->|accepted| R[Running pod]
```

Reading the diagram:

- **Two gates:** the first gives a quick answer to the developer. The second is the one that protects, because nobody walks around it.
- **Trust boundary:** the cluster API. Everything to the left of it can be skipped.
- **Failure:** a gate that is broken and lets everything through looks exactly like a gate that is happy. So test it with bad cases.

**A policy needs two kinds of cases.** Bad cases show that it refuses. Good cases show that it does not refuse everything. A rule that nobody has seen refuse something is not yet a rule.

The most common hole is a place that nobody thought of:

| Forgotten | Example |
| --- | --- |
| Another kind of object | The rule reads a `Deployment`, and the container comes in a `CronJob` or a `List` |
| Another list of containers | `initContainers` start first, and `kubectl debug` adds `ephemeralContainers` later |
| A name that only looks right | `registry.k8s.io.outside.example` begins with `registry.k8s.io` |
| A missing field | "The limit must be below 1 GB" says nothing if there is no limit |

In Rego, a missing field makes an expression **undefined**, and not false. A rule such as `container.limit > 100` is then simply not true, so nothing is refused. Write "refuse if not good" and not "refuse if bad".

## 2. What a Terraform scanner sees

A scanner such as Checkov compares your files with a long list of known habits. This is quick and useful, and it needs no account. But it cannot know your business:

| It sees | It does not see |
| --- | --- |
| Encryption is off | This bucket holds only public timetables |
| Port 22 is open to `0.0.0.0/0` | Port 443 is open for a page that is only for the office |
| `Principal: "*"` | A valid account that belongs to nobody you know |
| A value in the file | A value that somebody types at the start, or that a person changed in the console |

So use three layers: a scanner for common mistakes, a few rules of your own for your business, and a review by a person for everything new.

Rules of your own should read the **plan** in JSON. It holds the real values after all variables, and it says what will change. Two warnings: a plan can hold secrets, and a value that is only known later is missing in it. Refuse what you cannot check.

When you close a finding, write the reason beside the code, with an owner. You did this in [week 14](../week-14-sast-sca-secrets-and-sbom/theory.md).

## 3. A pod with few rights

You know the settings from last week. In Kubernetes they belong to the **pod**, and the team writes them into the manifest:

| Setting | Effect |
| --- | --- |
| `runAsNonRoot: true` | Refuses to start as root |
| `allowPrivilegeEscalation: false` | No program gets more rights later |
| `capabilities: {drop: [ALL]}` | None of the special rights of root |
| `seccompProfile: {type: RuntimeDefault}` | Unusual calls to the kernel are refused |
| `readOnlyRootFilesystem: true` | Nobody can change files in the container |
| `limits: {memory: ...}` | One program cannot take the memory of all |

You do not need to write rules for the first four. The [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) contain them, and one label on the namespace switches them on:

```yaml
pod-security.kubernetes.io/enforce: restricted
pod-security.kubernetes.io/enforce-version: v1.37
```

The levels are `privileged`, `baseline` and `restricted`. The fixed version protects you from surprises at the next upgrade. Use `warn` and `audit` first in a namespace that is already in use: they report, and they stop nothing. The standard does **not** ask for a read-only file system, a limit or a digest. Those are your own rules.

### Rights inside the cluster

RBAC gives rights to people and to **service accounts**. A `Role` belongs to one namespace, and a `ClusterRole` to all. A binding connects a role with an account. There is no "deny": rights only add up. So one forgotten binding is stronger than ten careful roles.

Some rights are larger than they look:

- **Create or change a workload** in a namespace: you can start a container that mounts any secret there, and you can use any service account of the namespace.
- **`list` or `watch` on secrets** shows their contents, and not only their names.
- **A star** also covers everything that will be invented later.

By default, every pod gets a key for the Kubernetes API. Most programs never use it, but an attacker will. Switch it off with `automountServiceAccountToken: false`.

A `Secret` in Kubernetes is encoded and not encrypted. Whoever can read the object has the text. Ask your provider whether the store behind it is encrypted, and use a secret store as in [week 7](../week-07-encryption-secrets-and-data/README.md).

## 4. Who may talk to whom?

Without rules, every pod reaches every other pod, also in other namespaces. A `NetworkPolicy` changes this:

```mermaid
flowchart LR
    V[Visitors<br>another namespace] -.->|refused| A
    W[web] -->|8080| A[app]
    A -->|5432| D[(database)]
    W -.->|refused| D
    A -.->|refused| V
    W & A & D -->|53, names| N[DNS]
```

Reading the diagram:

- **Allowed:** three kinds of arrows. Each is a line in a policy, on both sides: `web` may send, and `app` may receive.
- **Trust boundary:** around the database. Only `app` crosses it.
- **Failure:** if you forget DNS, `app.booking` cannot be found, and everything looks broken although the rule for port 8080 is right.

Start with a policy for all pods that allows nothing, and then add what is needed. Policies add up like rights.

**A `NetworkPolicy` is only a wish** if the network plugin does not support it. The cluster accepts the object without a warning, and nothing changes. So always test a connection that must fail. kind supports it since version 0.24.

These rules know addresses and ports, and not people. "Reception may read this letter" still belongs into the program.

## 5. The door of the cluster

Every request to create something passes through **admission**. Here a rule can say no:

| Way | Good for | Think about |
| --- | --- | --- |
| Pod Security label | The known dangers of a pod | Works per namespace |
| `ValidatingAdmissionPolicy` | Rules of your own, in CEL. It is part of Kubernetes, stable since 1.30. | It sees only the request. It cannot ask a registry. |
| Gatekeeper, Kyverno | Reports on old objects, ready rules, signatures | One more program with high rights, which must run |

A policy does nothing alone. A **binding** says where it counts and what happens. Read these three settings in every policy that you meet:

- **`validationActions`:** `Deny` stops, `Warn` tells the user, `Audit` writes to the log. Begin with `Warn` and `Audit`, look at the results, and then switch to `Deny`. Many teams forget the last step.
- **`failurePolicy`:** what happens if the rule itself has an error. `Fail` is safe and can stop your work. `Ignore` is comfortable and can be used by an attacker.
- **The selector:** "all except these two" also covers a namespace that is created tomorrow. "Only this one" does not.

Admission looks at **new** requests. What already runs stays as it is until it starts again.

Last week's question was who checks a signature. The answer is here, at the door. It needs a program that can ask the registry, such as Kyverno or the Sigstore policy controller. Decide what happens if this program is down: no new pods, or unchecked pods?

## Key points

- The pipeline informs, and the door protects. Use the same cases for both.
- Look at each way to start a container, and refuse what is not clearly good.
- A scanner knows habits, and you know the business.
- Rights and network rules add up. Look for the old binding.
- Prove a rule with something that must fail.
