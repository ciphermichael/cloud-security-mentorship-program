# Assignment: contain the clinic network

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics**, from week 4, has moved its appointments and patient records systems into one VPC. A laboratory partner sends test results to a file transfer server from the fixed address `198.51.100.25`. Last month the partner had a security incident. The IT lead asks: "If they got into our file server, what could they reach?"

## 1. Repair the network

The files are in `labs/week-06-segmentation/assignment`. At the start, 6 of 18 connections are correct:

```bash
cd labs/week-06-segmentation
python reach.py assignment
```

Edit `network.json` until all 18 are correct.

### Constraints

- Do not edit `requests.json` or `reach.py`.
- Do not use `all` or a range of ports.
- Use an address range as a source only for traffic that starts outside the VPC.
- Do not remove a host.

Reviewers will also test your design with connections you have not seen.

## 2. Report on the original network

Write no more than two pages for the IT lead about the network **as you found it**:

1. **The answer to their question** in the first two sentences.
2. **An attack path** from the partner's address to patient records, step by step. For each step, name the rule or route that allows it.
3. **Your top five faults** in order, each with evidence, effect, repair and what might stop working.
4. **The order of change**, so that the clinics can keep working. Include how you test and how you go back.
5. **What you did not assess.** The model leaves things out, and so does this file.

## 3. Choose a path to storage

The file transfer server saves results to S3. In one page, compare these for Larkfield: a public address with an internet route, a NAT gateway, a gateway endpoint and an interface endpoint. Consider security, cost, and access from the clinics' own offices. Choose one, write its endpoint policy in JSON if it has one, and say when your choice would be wrong.

## 4. Move it to Azure

In half a page, describe how you would keep the appointments and records systems apart in an Azure virtual network. Give the exact inbound rules for the records database, with priorities.

## Submission

Add a folder named `week-06` to your portfolio repository, on a branch with a pull request:

```text
week-06/
├── network.json
├── reach-output.txt
├── network-report.md
├── storage-path.md
└── azure-rules.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- `reach.py assignment` reports 18 of 18 with the original requests
- The attack path is possible in the original design, step by step
- Every repair says what might stop working
- What was not assessed is stated
- No real addresses, account IDs or personal data appear
