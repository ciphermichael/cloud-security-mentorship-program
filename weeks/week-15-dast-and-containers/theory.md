# Theory: DAST and containers

Read each section before the lab part named in the [schedule](README.md#schedule). Vendor facts were checked on 28 December 2026.

## 1. May I scan this?

Dynamic testing (DAST) sends requests to a running system. Some of them are attacks. So the first question is not technical:

| Question | You need |
| --- | --- |
| Who owns it? | You, or a written permission from the owner |
| What exactly? | Names and addresses, and what is excluded |
| When, and how strongly? | A time, a limit for requests, and which tests are allowed |
| What if something breaks? | A person whom you can call at once |

A cloud provider also has rules for tests on its platform. Read them before you scan something that you rent. "It is on the internet" is not a permission.

In this course you scan only programs on your own computer that belong to the course.

## 2. What a scan shows

```mermaid
flowchart LR
    S[Scanner] -->|requests| A[Application]
    A -->|answers| S
    S --> F[Findings]
    F --> C{Confirm<br>by hand}
    C -->|true| R[Repair and test]
    C -->|false| N[Note the reason]
    H[Human who knows<br>the business] -->|"may Ann see this?"| A
    H --> R
```

Reading the diagram:

- **Decision:** a finding is a guess, until a person has confirmed it.
- **Missing arrow:** the scanner does not know who may see what. Only the human has this question.
- **Failure:** a page that the scanner never reached is not in the report. Always ask for the list of pages.

| Type of scan | Does | Use |
| --- | --- | --- |
| Passive, such as the [ZAP baseline](https://www.zaproxy.org/docs/docker/baseline-scan/) | Follows links, reads answers | In each pipeline, against a test system |
| Active | Sends attacks to each field | Only on a test system, with permission. It can write and delete data. |
| Signed in | Sees what a user sees | Needed for nearly every real application |

### Four faults to know

- **Cross-site scripting (XSS):** a text from outside is put into a page and runs as a program in someone's browser. Repair: escape it where it goes into the page. A strict `Content-Security-Policy` is the second layer.
- **Broken access control:** the program checks that you are signed in, and not that this booking is yours. This is number one in the [OWASP Top 10](https://owasp.org/Top10/). Repair: compare the owner for each request, on the server.
- **Talkative errors:** a stack trace shows files, versions and sometimes data. Repair: a calm text for the user, and the details in the log.
- **Open redirect:** your address leads to an attacker's page. Repair: a list of allowed targets. A check that the text starts with `/` is not enough, because browsers read `//outside.example` as another site.

If somebody asks for a thing that is not theirs, "404, not found" is often better than "403, forbidden". It does not tell them that the thing exists.

## 3. Small and safe images

An image holds your program and everything around it. Each part can have vulnerabilities, and each tool helps an attacker who got in.

| Habit | Problem | Better |
| --- | --- | --- |
| `FROM python:3.12` | The tag moves, and the image holds hundreds of packages | A small base with a digest, `@sha256:...` |
| `COPY . .` | Notes, tests and local secrets go along | Copy the files that you need, and use `.dockerignore` |
| `ENV PASSWORD=...` | Everybody with the image can read it | Give it at the start, from a secret store |
| No `USER` | The program runs as root in the container | A user with a number, such as `USER 65532` |
| Delete a secret in a later line | The earlier layer still holds it | Never copy it. Use [build secrets](https://docs.docker.com/build/building/secrets/). |

**Distroless** images hold a language and no shell or package manager. This does not repair your program. It removes tools from the hands of an attacker, and it shortens the list of vulnerabilities.

A fixed digest also stands still when the base gets a security update. So let a tool such as Dependabot propose the new digest, and build again regularly.

**A container is not a virtual machine.** All containers on a server share its kernel. At the start, take away what the program does not need:

| Setting | Effect |
| --- | --- |
| `--read-only` | Nobody can change files in the container |
| `--cap-drop ALL` | None of the special rights of root |
| `--security-opt no-new-privileges` | No program can get more rights than it started with |
| **Never** `--privileged` or `/var/run/docker.sock` | Both give away the server |

## 4. Is it still our image?

A **tag** is a name that can be moved. A **digest** is a checksum of the content. If one byte changes, so does the digest. A digest says "this content", and a **signature** says "this content was approved by the holder of this key".

| Way to sign | How you know the signer | Good for |
| --- | --- | --- |
| Key pair | You have the public key | Private systems, and this lab |
| [Keyless](https://docs.sigstore.dev/cosign/signing/overview/) | A short certificate for an identity, such as one workflow in one repository | Pipelines, because there is no key to steal |

Keyless signing with the public service writes the identity and digest into a **public** log. This is its strength for open software. Do not use it by accident for a private project.

When you check a keyless signature, check **who** signed. "It has a valid signature" is worth nothing if anyone can sign. So `cosign verify` asks for the identity and the issuer.

The signature has to be checked where the image is **used**. If only the pipeline checks, an attacker who can write to the cluster goes around it. Next week you will see where this door is in Kubernetes.

A good signature does **not** say that the image is free of vulnerabilities, that the source was reviewed, or that the signer was honest. For the question "from which source and by which build?" there is provenance, for example [artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations) on GitHub.

## Key points

- Permission comes first, in writing.
- Confirm each finding, and ask which pages were not reached.
- Access control is found by people who know the business.
- Small base, one user without rights, no secrets, nothing extra.
- Deploy by digest, and check the signature where the image is used.
- A signature says who, and not how good.
