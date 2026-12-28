# Theory: forensics, threat intelligence and workload protection

Read each section before the lab part named in the [schedule](README.md#schedule). Links and facts were checked on 28 December 2026.

This page is not legal advice. If a case may go to a court, or if personal data is involved, ask a lawyer **before** you collect.

## 1. Evidence that others can trust

Evidence is useful if another person can check it. The **chain of custody** answers five questions for each file: what is it, where is it from, who took it, when, and did anybody change it since?

| Step | What to do |
| --- | --- |
| Before | Get the permission. Write down the case, the question and the scope. |
| Collect | Copy, and do not move. Read what disappears first. |
| Prove | Calculate a checksum at once, and keep the checksum in another place |
| Keep | Store the original read-only, with few readers. Work on a copy. |
| Hand over | Write down who gave what to whom, and when |

Read things in the order in which they disappear. [RFC 3227](https://www.rfc-editor.org/rfc/rfc3227.html) calls this the order of volatility:

```mermaid
flowchart LR
  memory["minutes: memory, connections, programs"] --> sensor["hours: sensor data, temporary files"]
  sensor --> logs["days: logs on the server"]
  logs --> archive["years: log archive, snapshots, metrics"]
  memory -.->|"gone when the container stops"| gone["lost"]
```

Reading the diagram:

- **Boundaries:** everything on the left lives on the workload. The archive on the right belongs in another account.
- **Decision:** stopping a container saves data from theft, and destroys the memory. Isolate it first if you can: cut the network, and keep it running.
- **Failure:** a source that you could not read belongs into the manifest. A silent gap looks like "nothing happened".

**In the cloud**, you often cannot touch a disk. You take a snapshot, export a log or ask an interface. Write down the request, the account, the region and the person. Use a role that can only read, and copy the result into an account for evidence. The snapshot of an encrypted disk needs the key, so check the key policy before the bad night.

A checksum proves that the file did not change **after** you took it. It does not prove that the file was true when you took it.

## 2. Logs that defend themselves

An attacker with enough rights changes the log. Three things help:

- **Another account.** The attacked account may write there, but not delete.
- **Copies.** An alarm system that gets events at once still has the record that somebody deleted later.
- **A chain.** AWS CloudTrail can write a [digest file](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html) each hour. It holds the SHA-256 of each log file, the hash of the digest before, and a signature. So a changed or deleted file becomes visible, and an hour without any activity can be told from an hour with a deleted file.

If a log was changed, the records that are still there may be true. But you may not say, "nothing else happened".

## 3. A timeline with confidence

**Bring all times to UTC**, and keep the original time too. Three things go wrong again and again:

| Problem | Example | Correction |
| --- | --- | --- |
| No zone is written | `2026-12-17 03:02:11` | Ask how the system is configured |
| Summer time | 02:30 exists twice in one night | Use the zone of the place, and not a fixed number |
| The clock is wrong | It shows 09:55:50 at 10:00:00 | Compare it with a good clock at the collection |

A record also has a **meaning** of its time: the start of the request, the end of it, the time of the delivery or the start of an hour. Flow logs and metrics cover a period. "03:00, 1.9 GB" means "between 03:00 and 04:00".

**Separate what you see from what you conclude:**

- Seen: "The key of `svc-tickets` was used from 198.51.100.23 at 04:31:18 UTC."
- Concluded: "The attacker came back."

Then say how sure you are, with words that you explain:

| Word in this course | Meaning |
| --- | --- |
| Confirmed | At least two sources that do not depend on each other |
| Likely | One source, and nothing speaks against it |
| Open | The evidence is missing or does not answer the question |
| Wrong | The evidence speaks against it |

**Two copies are one source.** If the alarm system gets its events from the trail, both have the same mistakes. A sensor on the server is a second source.

Look actively for evidence **against** your idea. Ask, "What would I see if I were wrong?" Many investigations fail because the first story sounded good.

## 4. Intelligence: useful, or only interesting?

An **indicator** is a value that was seen in an attack: an address, a name or a checksum. Addresses change their owner within days. So an indicator without a time is hardly worth anything.

Ask five questions:

1. **When** was it valid? Compare with the time of the event, and not with today.
2. **Who** says it, and how do they know? Three feeds that copy from each other are one source.
3. **How sure** are they?
4. **Who else** uses this value? Thousands of customers share the addresses of a content network.
5. **What would we do** differently? If the answer is "nothing", it is only interesting.

The standard STIX has fields for this: [`valid_from`, `valid_until` and `confidence`](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html).

**Silence is not "clean".** A feed that did not answer knows nothing. A feed that does not know a value has not declared it harmless. Report both, and report them differently.

**Be careful with names of groups.** An attacker can rent the same address, copy the same tool and leave false traces. Your management mostly needs to know what to close, and not who it was.

**Be careful when you ask.** Uploading a file of the case to a public service shows it to others, and perhaps to the attacker. Ask with a checksum, and only with permission.

The [Traffic Light Protocol](https://www.first.org/tlp/) 2.0 says who may read a message:

| Label | You may share it with |
| --- | --- |
| `TLP:RED` | Nobody. It is only for the people who got it. |
| `TLP:AMBER+STRICT` | Your organisation, if they need it |
| `TLP:AMBER` | Your organisation and its clients, if they need it |
| `TLP:GREEN` | Your community, but not in public |
| `TLP:CLEAR` | Everybody |

## 5. Protection while it runs

A scan finds a weakness before the start. A **runtime sensor** sees what the workload really does: programs, files and connections. [Falco](https://falco.org/docs/) is a free sensor with public rules. Cloud providers have their own, for example [Runtime Monitoring in GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/runtime-monitoring.html).

Containers make this easier than servers: a good container always does the same few things. So describe the normal, and look at the rest.

| Weak rule | Better rule | Why |
| --- | --- | --- |
| The program is named `miner` | It starts from `/tmp` | A name costs the attacker nothing |
| A shell starts | A **web server** starts a shell | Health checks start shells, too |
| No alarms from container `build` | No alarm from `dpkg` in `build` for this folder | An exception is a hole, so make it small |

**Before the alarm wakes a person**, let the rule run silently for a week and read what it finds. Each rule needs a sentence: what do you do when it fires?

**Automatic answers are dangerous.** A program may collect evidence and tell a person. Stopping or isolating a workload needs a scope, a limit and an approval, as in [week 12](../week-12-incident-response-and-safe-automation/README.md). Otherwise an attacker can use your rule to stop your business.

## 6. The report

Write the report so that a busy person can stop after the first page:

1. **Answer:** what happened, what was taken, is it over?
2. **Confidence:** what is confirmed, likely and open? Which evidence is missing, and why?
3. **Timeline:** ten lines, and not three hundred
4. **What to do:** each step with an owner and a date
5. **Appendix:** manifest, checksums, tools with versions, and the corrections of the clocks

Never write "there is no evidence of theft" if you mean "the log is gone".

## Key points

- Read first what disappears first, and write down what you did not get.
- A checksum in the same folder as the evidence proves little.
- A gap in the log is a finding, and it limits every "nothing else".
- Two copies are one source.
- "Unknown" is an honest result, and "clean" is a promise.
