# Lab guide: segment the booking network

<!-- lab: labs/week-06-segmentation -->

Harbourline's booking system works, and it was built in a hurry. A customer's security questionnaire asks: "Can your database be reached from the internet?" Nobody is sure. You will find out, repair the design and prove the result.

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | Segment a network | None | Free |
| 2 | Read Azure and Google Cloud rules | None | Free |
| 3 | Decide whether a WAF rule is ready | None | Free |
| 4 | Test the network as code | None | Free |
| 5 | Optional: build it in AWS | AWS | No charge expected |

Parts 1 to 4 run on your computer. Part 4 downloads the Terraform provider for AWS, which is several hundred megabytes, but contacts no AWS account. The commands and outputs in parts 1 to 4 are tested automatically on Ubuntu.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Install Terraform 1.9 or later for part 4. From the repository root:

```bash
cd labs/week-06-segmentation
```

## Part 1: segment a network

`booking/network.json` describes the network, and `booking/requests.json` lists connections that must work (A) and must not (D). `reach.py` is a small model of AWS routes and security groups. Read the notes at the top of the file to see what it leaves out.

**1. See what is wrong.**

<!-- run -->

```bash
python reach.py booking
```

<!-- output -->

```text
ok    A1  203.0.113.9 -> load-balancer:443     allow: from the internet
ok    A2  2001:db8::9 -> load-balancer:443     allow: from the internet
ok    A3  load-balancer -> api:8443            allow: inside the network
ok    A4  api -> database:5432                 allow: inside the network
WRONG A5  api -> s3:443                        allow: through the internet path
WRONG D1  203.0.113.9 -> database:5432         allow: from the internet
WRONG D2  2001:db8::9 -> admin:22              allow: from the internet
WRONG D3  load-balancer -> database:5432       allow: inside the network
WRONG D4  load-balancer -> api:22              allow: inside the network
WRONG D5  database -> 203.0.113.9:443          allow: through the internet path
WRONG D6  api -> 203.0.113.9:443               allow: through the internet path
WRONG D7  admin -> api:8443                    allow: inside the network
4 of 12 connections are correct.
```

You can now answer the questionnaire: yes, it can.

**2. Explain before you repair.** For D1 and D2, write down every condition that makes the connection possible. Section 2 of the [theory](theory.md) lists them. Why might a colleague who searched for "22" have missed D2?

**3. Edit `booking/network.json`** until all twelve are correct. Do not edit `requests.json`. Use a security group as the source wherever you can.

- A route has a target of `internet-gateway`, `nat` or, for `s3`, `gateway-endpoint`.
- Ports are one number, a range such as `20-30`, or `all`.
- A rule may name a range, a security group or `s3`.

<details>
<summary>One way to do it</summary>

<!-- file: booking/network.json -->

```json
{
  "subnets": {
    "public": {
      "cidr": "10.40.16.0/26",
      "routes": {"0.0.0.0/0": "internet-gateway", "::/0": "internet-gateway"}
    },
    "app": {"cidr": "10.40.24.0/22", "routes": {"s3": "gateway-endpoint"}},
    "data": {"cidr": "10.40.18.0/24", "routes": {}}
  },
  "hosts": {
    "load-balancer": {
      "subnet": "public",
      "address": "10.40.16.10",
      "public": true,
      "security_groups": ["web"]
    },
    "admin": {"subnet": "public", "address": "10.40.16.20", "security_groups": ["admin"]},
    "api": {"subnet": "app", "address": "10.40.24.10", "security_groups": ["api"]},
    "database": {"subnet": "data", "address": "10.40.18.10", "security_groups": ["database"]}
  },
  "security_groups": {
    "web": {
      "inbound": [{"from": "0.0.0.0/0", "ports": "443"}, {"from": "::/0", "ports": "443"}],
      "outbound": [{"to": "api", "ports": "8443"}]
    },
    "admin": {"inbound": [], "outbound": []},
    "api": {
      "inbound": [{"from": "web", "ports": "8443"}],
      "outbound": [{"to": "database", "ports": "5432"}, {"to": "s3", "ports": "443"}]
    },
    "database": {"inbound": [{"from": "api", "ports": "5432"}], "outbound": []}
  }
}
```

<!-- run -->

```bash
python reach.py booking | tail -n 1
```

<!-- output -->

```text
12 of 12 connections are correct.
```

The administration host keeps its place but has no rules, so nobody can use it. The better step is to delete it and use Session Manager, which needs no inbound rule.

</details>

**4. Test your design's depth.** Give the database a public address again (`"public": true`) and run the checker. Is it exposed? Take the address away and open its rule to `0.0.0.0/0` instead. Is it exposed now? What does this tell you about using more than one control?

<details>
<summary>Answer</summary>

Neither change alone exposes it. The first has no rule and no internet route. The second has no public address and no route. It takes several mistakes together, which is the purpose of layers. The second change is still a fault: every system inside the network can now reach the database, and D3 fails only if the load balancer's outbound rules are also wide.

</details>

## Part 2: read Azure and Google Cloud rules

`data/azure-nsg.json` and `data/gcp-firewall.json` hold inbound rules. **Predict each answer first**, then check it with `priority.py`.

| | File | From | Port | Your prediction |
| --- | --- | --- | --- | --- |
| 1 | Azure | 203.0.113.9 | 22 | |
| 2 | Azure | 198.51.100.7 | 22 | |
| 3 | Azure | 10.40.1.5, another subnet | 22 | |
| 4 | Azure | 198.51.100.7 | 5432 | |
| 5 | Google Cloud | 203.0.113.9 | 443 | |
| 6 | Google Cloud | 198.51.100.7 | 22 | |
| 7 | Google Cloud | 198.51.100.7 | 3389 | |

<!-- run -->

```bash
python priority.py data/azure-nsg.json --from 203.0.113.9 --port 22
python priority.py data/azure-nsg.json --from 198.51.100.7 --port 22
python priority.py data/azure-nsg.json --from 10.40.1.5 --port 22
python priority.py data/azure-nsg.json --from 198.51.100.7 --port 5432
python priority.py data/gcp-firewall.json --from 203.0.113.9 --port 443
python priority.py data/gcp-firewall.json --from 198.51.100.7 --port 22
python priority.py data/gcp-firewall.json --from 198.51.100.7 --port 3389
```

<!-- output -->

```text
allow by temp-support (priority 110)
deny by deny-ssh (priority 300)
allow by AllowVnetInBound (priority 65000)
allow by allow-management (priority 310)
deny by block-web-from-test-range (priority 1000)
allow by default-allow-ssh (priority 65534)
deny by deny-admin-ports (priority 2000)
```

Answer in your notes:

1. Someone believes that `deny-ssh` closes SSH from the internet. Why are they wrong?
2. What does result 3 say about segmentation in this Azure network? Write the rule you would add, with its priority.
3. Which database is likely to be exposed by `allow-management`, and why is the range hard to notice?
4. Result 7 is a deny, but the rule `default-allow-rdp` still exists. Is that good enough?

<details>
<summary>Answers</summary>

1. `temp-support` has a lower number, so it decides first for 203.0.113.0/24. "Temporary" rules need an owner and an end date.
2. Any subnet can reach any other. Add a deny from `VirtualNetwork` for all ports, with a number above the allows you need and below 65000, such as 4000. First add the allows for known flows, or you will cause an outage.
3. PostgreSQL uses 5432, which is inside 5000 to 6000. Nobody reading the rule sees the word "database".
4. It works today, and it fails on the day somebody removes or renumbers the deny. Delete the rules that you do not want.

</details>

## Part 3: decide whether a WAF rule is ready

The team added a rule named `sqli-query`, in count mode, to detect SQL injection. The product owner wants it to block from Monday. `data/waf-log.jsonl` holds synthetic records in the format of an AWS WAF log.

**1. Look at one record** and find the client, the path, the query string and the rule that decided:

```bash
head -n 1 data/waf-log.jsonl | python -m json.tool
```

**2. Write `waf_summary.py`.** For each match of a counting rule, print the client, the path and the decoded query string. Then print how many requests each rule blocked. Use what you learnt in week 3 about untrusted text.

<details>
<summary>One way to do it</summary>

<!-- file: waf_summary.py -->

```python
"""Summarise counted matches and blocks in an AWS WAF log."""

import json
import sys
from collections import Counter
from urllib.parse import unquote


def main():
    blocked = Counter()
    with open(sys.argv[1], encoding="utf-8") as log:
        for line in log:
            record = json.loads(line)
            request = record["httpRequest"]
            for match in record.get("nonTerminatingMatchingRules") or []:
                query = ascii(unquote(request["args"]))
                print(match["ruleId"], request["clientIp"], request["uri"], query)
            if record["action"] == "BLOCK":
                blocked[record["terminatingRuleId"]] += 1
    for rule, count in blocked.items():
        print(f"{rule} blocked {count}")


main()
```

</details>

<!-- run -->

```bash
python waf_summary.py data/waf-log.jsonl
```

<!-- output -->

```text
sqli-query 203.0.113.50 /booking "id=1' OR 1=1--"
sqli-query 203.0.113.50 /booking 'id=1 UNION SELECT user,pass'
sqli-query 203.0.113.50 /booking 'id=1; DROP TABLE x'
sqli-query 203.0.113.50 /booking "id=0' OR 'a'='a"
sqli-query 192.0.2.31 /search "q=union street 'select' cabin"
sqli-query 192.0.2.44 /search "q=union street 'select' cabin"
login-rate-limit blocked 9
```

**3. Write your recommendation** in half a page: block on Monday, or not? Include what the log cannot tell you.

<details>
<summary>What a good answer includes</summary>

- Four matches are attacks from one address. Two are customers looking for a "select" cabin near Union Street. Blocking everywhere would stop them.
- Block on `/booking`, where an ID should be a number, and keep counting on `/search` while the rule is refined.
- The four attack requests were **allowed**, because the rule only counts. Whether they worked is unknown. Check the application and database logs today.
- The log covers under half an hour, which is too little to represent normal use.
- The lasting repair is in the application: parameterised queries, and rejecting an ID that is not a number.

</details>

## Part 4: test the network as code

`terraform/` holds the repaired design as code. Read `main.tf` and `security-groups.tf`, and match each resource to part 1.

**1. Run its tests.** They use a mock provider, so you need no credentials.

<!-- run -->

```bash
cd terraform
terraform init -input=false >/dev/null && terraform test -no-color | tail -n 1
```

<!-- output -->

```text
Success! 6 passed, 0 failed.
```

**2. Break it on purpose.** In `security-groups.tf`, find the rule `flow` for ingress. Replace the line that begins `referenced_security_group_id` with `cidr_ipv4 = var.vpc_cidr`, and run the tests again. Read the message, then undo the change with `git restore security-groups.tf`.

**3. Write one more test** in `tests/network.tftest.hcl`: the data tier's route table must not have an endpoint or internet route. See it fail once.

**4. Know the limits.** A mock test proves what your code **asks for**. It does not prove that AWS accepts it or that traffic flows. In your notes, name two mistakes that these tests cannot find.

## Part 5, optional: build it in AWS

This part has not been tested against a live account.

**Cost.** A VPC, subnets, route tables, security groups and a gateway endpoint have no hourly charge. The code creates no NAT gateway, interface endpoint, public address or server. Check the plan yourself.

**Permissions.** You need to create and delete VPC resources. Use your own lab account from the [setup guide](../../docs/lab-environment-setup.md#a-safe-cloud-account), never an employer's.

1. Confirm the account with `aws sts get-caller-identity`.
2. From `terraform/`, make a plan and read it:

   ```bash
   terraform plan -var 'bucket_names=["your-own-bucket-name"]' -out=network.tfplan
   ```

   Look for anything with `0.0.0.0/0`. There should be two: the visitors' rule and the public route.
3. Apply exactly that plan: `terraform apply network.tfplan`.
4. Compare AWS with your model. List the rules with `aws ec2 describe-security-group-rules`.
5. Destroy it: `terraform destroy -var 'bucket_names=["your-own-bucket-name"]'`.
6. Prove that it is gone:

   ```bash
   aws ec2 describe-vpcs --region eu-west-2 --filters Name=tag:Lab,Values=week-06-segmentation --query 'Vpcs[].VpcId'
   ```

   The answer should be `[]`.

## Clean up

Copy your work to your portfolio repository. From `labs/week-06-segmentation`, put the files back with `git restore booking terraform`, and delete `waf_summary.py` and `terraform/.terraform`.

## Evidence to keep

- Your `network.json`, the output showing 12 of 12, and your notes on D1 and D2
- Your predictions for part 2, which ones were wrong, and why
- Your recommendation about the WAF rule
- Your extra Terraform test, and the output when it failed

Do not include real account IDs or addresses.

## Further challenges

- Add network ACLs to `reach.py`. Remember that they are stateless.
- Write the same design for Azure on paper. Where do you need a deny rule?
- List what must change to connect Harbourline's office, `10.40.0.0/20`, to this VPC.
