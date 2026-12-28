# Lab guide: find the holes on paper

<!-- lab: labs/week-19-threat-model -->

Harbourline wants to let passengers board with their phones. Before that, the head of security asks two questions: "How does our booking system work today?" Nobody has a drawing. And, "Is the new design safe?" You have one afternoon for each question.

| Part | Task | Needs | Cost |
| --- | --- | --- | --- |
| 1 | Draw the system | Python | Free |
| 2 | Threats and answers | Python | Free |
| 3 | Review a design | Python | Free |

The checkers find gaps. They cannot say whether your ideas are good. Show your results to another person if you can.

The commands and outputs are tested automatically on Ubuntu.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then:

```bash
cd labs/week-19-threat-model
```

## Part 1: draw the system

**1. Read `booking/system.md`.** Draw the system on paper first. Do not begin with the file.

**2. A colleague has begun a model** in `booking/model.json`. Look for the gaps:

<!-- run -->

```bash
python check_model.py booking/model.json
```

<!-- output -->

```text
ok  the names fit together
GAP every flow of the description is there: read paragraph 3 again; read paragraph 4 again; read paragraph 5 again (and 1 more)
GAP strangers have their own zones: zone cloud holds strangers and your own programs; your own side is only one zone
GAP each flow says what it carries and how the sender proves who they are: f2: 'proof' is empty
ok  each flow across a boundary has a threat
ok  each store has a threat
GAP all six questions were asked: nobody asked about denial of service; nobody asked about elevation of privilege; nobody asked about repudiation (and 1 more)
GAP each threat is a full sentence: t1 is too short: who does what, and what is the harm?; t2 is too short: who does what, and what is the harm?
GAP the risks differ: nearly everything has the same risk
GAP each threat has an answer, an owner and a test: t1 has no owner; t2 has no owner
3 of 10 checks pass.
```

"SQL injection" with risk 9, answer "WAF", without an owner: this is how many real threat models look.

**3. Complete `elements` and `flows`.** Use the names in bold from the description.

- `kind` is `person`, `external`, `program` or `store`.
- An arrow goes in the direction of the **data**. A job that reads a database gets an arrow from the database.
- `zone` is a name that you choose. People and other companies never share a zone with your programs. Your own side needs at least two zones.
- `proof` says how the receiver knows who is sending. If the description says nothing, write this. It is a finding.

Print your model as a diagram, and put it into a Markdown file in a block with the language `mermaid`. GitHub draws it:

```bash
python check_model.py booking/model.json --draw
```

**4. Explain the drawing** to somebody who does not know the system, in three minutes. Write down what they ask.

## Part 2: threats and answers

**1. Go along the arrows** that cross a boundary, and then to each store. Ask the six questions of STRIDE. Write at least one threat for each arrow and store, as a full sentence.

**2. Rank them** with `likelihood` and `impact` from 1 to 3.

**3. Give each threat an answer:** `reduce`, `accept`, `avoid` or `transfer`, and an `owner`. Everything except `accept` needs a `control` and a `test`. A risk of 6 or more is too large to accept in this exercise. If you accept something, write the reason into `why`.

<details>
<summary>One possible model. Try for two hours first.</summary>

<!-- file: booking/model.json -->

```json
{
  "system": "booking",
  "elements": [
    {"id": "customer", "kind": "person", "zone": "internet"},
    {"id": "crew", "kind": "person", "zone": "internet"},
    {"id": "support", "kind": "person", "zone": "office"},
    {"id": "payment-provider", "kind": "external", "zone": "payment company"},
    {"id": "web", "kind": "program", "zone": "public part"},
    {"id": "app", "kind": "program", "zone": "inner part"},
    {"id": "report-job", "kind": "program", "zone": "inner part"},
    {"id": "database", "kind": "store", "zone": "inner part"},
    {"id": "storage", "kind": "store", "zone": "public part"},
    {"id": "pipeline", "kind": "program", "zone": "build system"}
  ],
  "flows": [
    {"id": "f1", "from": "customer", "to": "web", "data": "password, booking", "proof": "password"},
    {"id": "f2", "from": "web", "to": "app", "data": "booking", "proof": "role of the web program"},
    {"id": "f3", "from": "app", "to": "database", "data": "names, telephone and car numbers", "proof": "role of the app"},
    {"id": "f4", "from": "app", "to": "payment-provider", "data": "price, number of the booking", "proof": "key of the provider"},
    {"id": "f5", "from": "payment-provider", "to": "app", "data": "the message: paid", "proof": "none is described"},
    {"id": "f6", "from": "support", "to": "web", "data": "password, changes to bookings", "proof": "password"},
    {"id": "f7", "from": "database", "to": "report-job", "data": "all passengers of the next day", "proof": "role of the job"},
    {"id": "f8", "from": "report-job", "to": "storage", "data": "passenger list", "proof": "role of the job"},
    {"id": "f9", "from": "storage", "to": "crew", "data": "passenger list", "proof": "only the long link"},
    {"id": "f10", "from": "pipeline", "to": "app", "data": "new versions", "proof": "role that may change everything"}
  ],
  "threats": [
    {"id": "t1", "at": "f5", "stride": "spoofing", "text": "A stranger calls the address with the message 'paid' and travels without paying.", "likelihood": 3, "impact": 2, "answer": "reduce", "control": "Check the signature of the provider, and ask the provider for the state of the payment", "test": "Send 'paid' without a signature, and expect an open booking", "owner": "app team"},
    {"id": "t2", "at": "f9", "stride": "information disclosure", "text": "A crew member forwards the link, and anybody can read the names and numbers of all passengers.", "likelihood": 3, "impact": 3, "answer": "reduce", "control": "The crew signs in, and the list is deleted after the journey", "test": "Open the link in a browser without a session, and expect no list", "owner": "app team"},
    {"id": "t3", "at": "f10", "stride": "elevation of privilege", "text": "Somebody who can change the pipeline gets every right in the account, and can read all data.", "likelihood": 2, "impact": 3, "answer": "reduce", "control": "The pipeline may only change the app, and a second person approves each release", "test": "Let the pipeline try to read the database, and expect a refusal", "owner": "platform team"},
    {"id": "t4", "at": "f6", "stride": "elevation of privilege", "text": "A customer calls the function 'change booking' directly, because only the button is hidden.", "likelihood": 2, "impact": 3, "answer": "reduce", "control": "The app checks the role for each change, and support uses its own address", "test": "Send a change with the session of a customer, and expect a refusal", "owner": "app team"},
    {"id": "t5", "at": "f1", "stride": "spoofing", "text": "An attacker tries passwords from other thefts and signs in as a customer who uses the same one.", "likelihood": 3, "impact": 2, "answer": "reduce", "control": "A limit for tries, a check against known passwords, and passkeys as an offer", "test": "Send 50 wrong passwords in a minute, and expect a pause", "owner": "app team"},
    {"id": "t6", "at": "database", "stride": "repudiation", "text": "A support member changes a booking and says later that it was somebody else. Nobody can prove it.", "likelihood": 2, "impact": 2, "answer": "reduce", "control": "Write each change with person, time and old value into a log in another account", "test": "Change a booking, and find the entry with the right person", "owner": "app team"},
    {"id": "t7", "at": "f2", "stride": "denial of service", "text": "A program books and cancels thousands of places, so that real customers find no free ferry.", "likelihood": 2, "impact": 2, "answer": "reduce", "control": "A limit for open bookings of each customer, and an alarm for unusual numbers", "test": "Open 20 bookings with one account, and expect a stop", "owner": "app team"},
    {"id": "t8", "at": "f4", "stride": "tampering", "text": "A customer changes the price in the browser, and the app sends the wrong price to the provider.", "likelihood": 2, "impact": 2, "answer": "reduce", "control": "The app calculates the price again and never takes it from the browser", "test": "Send a booking with the price 0.01, and expect the real price", "owner": "app team"},
    {"id": "t9", "at": "storage", "stride": "tampering", "text": "A colleague with access to the storage changes the list, so that a passenger is missing at boarding.", "likelihood": 1, "impact": 2, "answer": "accept", "why": "Few people have access, and the crew also counts the passengers.", "owner": "head of operations"},
    {"id": "t10", "at": "f8", "stride": "information disclosure", "text": "The job writes the list into a wrong, public place after a change of its settings.", "likelihood": 1, "impact": 3, "answer": "reduce", "control": "Public access is blocked for the whole account, and a rule reports changes", "test": "Try to make the storage public, and expect a refusal", "owner": "platform team"}
  ]
}
```

As a diagram:

```mermaid
flowchart LR
  subgraph "internet"
    customer([customer])
    crew([crew])
  end
  subgraph "office"
    support([support])
  end
  subgraph "payment company"
    payment-provider[/payment-provider/]
  end
  subgraph "public part"
    web[web]
    storage[(storage)]
  end
  subgraph "inner part"
    app[app]
    report-job[report-job]
    database[(database)]
  end
  subgraph "build system"
    pipeline[pipeline]
  end
  customer ==>|f1| web
  web ==>|f2| app
  app -->|f3| database
  app ==>|f4| payment-provider
  payment-provider ==>|f5| app
  support ==>|f6| web
  database -->|f7| report-job
  report-job ==>|f8| storage
  storage ==>|f9| crew
  pipeline ==>|f10| app
```

</details>

<!-- run -->

```bash
python check_model.py booking/model.json
```

<!-- output -->

```text
ok  the names fit together
ok  every flow of the description is there
ok  strangers have their own zones
ok  each flow says what it carries and how the sender proves who they are
ok  each flow across a boundary has a threat
ok  each store has a threat
ok  all six questions were asked
ok  each threat is a full sentence
ok  the risks differ
ok  each threat has an answer, an owner and a test
10 of 10 checks pass.
```

**Answer in your notes:**

- Which threat did you find only because of the question of the checker, and which one did the checker not ask for?
- Look at "paid" in paragraph 3 again. How do you prove that your control works, without stealing a journey?
- The crew's link "holds a long number". Why is this not enough?

## Part 3: review a design

**1. Read `booking/design.md` twice.** The first time, only try to understand it. The second time, mark each statement: good, faulty, or "I must ask".

**2. Write your findings** into `booking/findings.csv`, one line for each faulty statement: its number, how serious it is, the harm in one sentence, and a proposal. Seven statements hold a fault that must be repaired. The others are reasonable.

<!-- run -->

```bash
python check_review.py booking/design.md booking/findings.csv
```

<!-- output -->

```text
0 of 7 faults found.
The review is not ready.
```

- One statement fails open.
- Two of them become worse together. Which two?
- One fault is not a technical one.

<details>
<summary>One possible review. Try for 45 minutes first.</summary>

<!-- file: booking/findings.csv -->

```csv
statement,severity,harm,proposal
D2,high,"A passenger counts up by one and shows the ticket of a stranger.","Use a long random number that is good for one journey."
D5,high,"Whoever finds a tablet reads the names of all passengers of the day.","A short code or a fingerprint, and the list disappears after the journey."
D7,medium,"Nobody can say who scanned, and a former colleague still knows the password.","An own account for each person, or a key for each tablet that can be blocked."
D10,high,"Cutting the network is enough to travel without a ticket.","Show yellow, use the saved list from D4, and let a person decide."
D13,medium,"A theft in ten years still hurts children who travelled today.","Delete the names after a time that somebody has decided and written down."
D14,high,"Developers and their tools see real passengers, with weaker protection.","Make invented data, and test with it."
D17,high,"In a danger, two people wait for each other.","Name one role that decides, and a deputy. Practise it once a year."
```

D4 and D5 are worse together: the list is on the tablet, and the tablet has no lock. D4 alone is a good idea, because it also repairs D10.

</details>

<!-- run -->

```bash
python check_review.py booking/design.md booking/findings.csv
```

<!-- output -->

```text
7 of 7 faults found.
The review is ready.
```

**3. Write to the team.** Send a message of at most 150 words to the authors. Begin with two things that are good in the design, for example D8 and D11, and say why they must stay. Then name the two faults that must be repaired before the start.

**4. Decide one question.** For D10, write an architecture decision record of half a page: the situation, the decision, the other ways and the consequences. What does the crew do at sea, without a network, when it rains?

## Clean up

Nothing runs in the cloud. To begin again, run `git restore .` in this folder.

## Evidence to keep

- Your model, your diagram and the output of `check_model.py`
- The questions of the person to whom you explained the drawing
- Your findings, your message to the team and your decision record
- Your notes on the questions

## Further challenges

- Change the system: the ferry company wants to send a text message when a ferry is late. Which new arrows and threats appear? How long did the change take you?
- Compare your model with a drawing in [Threat Dragon](https://owasp.org/www-project-threat-dragon/). What is easier there, and what is easier in a text file?
- Add a check to `check_model.py` for a gap that you find important. Show a model that fails it.
