# Theory: threat modelling and architecture review

Read each section before the lab part named in the [schedule](README.md#schedule). Links and facts were checked on 28 December 2026.

## 1. Four questions

Threat modelling is thinking about a system with a method. The [Threat Modeling Manifesto](https://www.threatmodelingmanifesto.org/) asks four questions:

| Question | Result |
| --- | --- |
| What are we working on? | A diagram that everybody agrees with |
| What can go wrong? | A list of threats |
| What are we going to do about it? | An answer for each threat, with an owner |
| Did we do a good enough job? | Tests, and a date to look again |

Do it **before** building, and again when something important changes: new data, a new partner, a new way in. An afternoon with the team is better than forty pages from one expert, because the team knows what really happens.

## 2. Draw what moves

A **data flow diagram** has five kinds of things:

| Thing | Example | Shape in this course |
| --- | --- | --- |
| Person | A customer | Rounded |
| External system | A payment company | Slanted |
| Program | A web page, a job | Box |
| Store | A database | Cylinder |
| Flow | "booking with name" | Arrow, in the direction of the data |

Then draw the **trust boundaries**: lines where one side has no reason to believe the other. They are where an owner, a network, a right or a company changes.

```mermaid
flowchart LR
  subgraph "internet"
    guest([guest])
  end
  subgraph "public part"
    page[page]
  end
  subgraph "inner part"
    orders[orders]
    data[(data)]
  end
  subgraph "other company"
    mail[/mail service/]
  end
  guest ==>|name, order| page
  page ==>|order| orders
  orders -->|order| data
  orders ==>|address, text| mail
```

Reading the diagram:

- **Boundaries:** the boxes with a title. The thick arrows cross them, so look there first.
- **Decision:** `orders` must check everything that `page` sends, although both belong to us. The page speaks with strangers.
- **Failure:** what is not drawn is not discussed. The usual gaps are backups, logs, the release pipeline, support people and jobs at night.

For each arrow, write down **what** it carries, and **how the receiver knows who is sending**. An empty second answer is often the first threat.

## 3. What can go wrong, and what then?

**STRIDE** helps you not to forget a direction:

| Word | Question at an arrow or a store | Against it |
| --- | --- | --- |
| **S**poofing | Can somebody pretend to be another? | Sign-in, signature |
| **T**ampering | Can somebody change it? | Checks on the server, signature, rights |
| **R**epudiation | Can somebody deny that they did it? | A log that they cannot change |
| **I**nformation disclosure | Can somebody read it? | Rights, encryption, less data |
| **D**enial of service | Can somebody stop it? | Limits, a second way |
| **E**levation of privilege | Can somebody get more rights? | A check for each action |

STRIDE does not ask about privacy, safety or honest mistakes. Add these questions: "Do we need this data at all?", "Who gets hurt if this is wrong?" and "What if somebody makes a mistake on a bad day?"

**Write a threat as a sentence:** who does what, by which way, and what is the harm?

- Weak: "SQL injection".
- Better: "A visitor writes a command into the search field and reads the telephone numbers of all customers."

The second sentence can be ranked, tested and explained to a manager.

**Rank with small numbers.** Likelihood and impact from 1 to 3 are enough. The number is not a measurement. It is a way to find out that two people think differently, and to talk about why. If everything is a 9, you have not ranked anything.

| Answer | Meaning | Example |
| --- | --- | --- |
| Reduce | Build a control | Check the signature of the message |
| Avoid | Do not do it | Do not store the car number |
| Transfer | Another party carries a part | A payment company handles the cards. The harm to your name stays with you. |
| Accept | Live with it, on purpose | A small risk, with an owner and a reason |

**Each control needs a test that can fail.** "We use encryption" is not a test. "Read the file without the key, and expect a refusal" is one. If you cannot think of a test, the control is probably a wish.

## 4. Reviewing a design

A review asks whether a design does what it must do, also on a bad day. Read a design with these questions:

1. **Who decides?** Look for rights, approvals and people who can walk around them.
2. **What if a part is silent?** Look for "if it does not answer, then". This is where designs fail open.
3. **How long does something live?** Keys, sessions, data, exceptions.
4. **Who else gets the data?** Partners, tests, logs, tools.
5. **What is not written?** Often the most important finding is a missing sentence.
6. **Do two sentences disagree?** One part promises what another part breaks.

Frameworks help you not to forget a subject, for example the [security pillar](https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html) of the AWS Well-Architected Framework. They do not replace the questions.

**A finding that helps** has five parts: the place, what is wrong, the harm, a proposal, and how urgent it is. Write about the design and not about its author. Also write down what is good, so that nobody removes it later.

Separate three groups:

| Group | What to do |
| --- | --- |
| Must be repaired before the start | Say so clearly, with the harm |
| Should be better | Give it a date |
| Matter of taste | Keep it for yourself |

If the team does not agree, the owner of the risk decides, and not the reviewer. Write the decision down, with its reason. An **architecture decision record** is one page: the situation, the decision, the other ways, and the consequences.

## Key points

- Draw first, and let the team correct the drawing.
- Look at the arrows that cross a boundary.
- A threat is a sentence, a control has a test, and a risk has an owner.
- "If it does not answer" is the most interesting sentence in a design.
- Review the design, and respect the people.
