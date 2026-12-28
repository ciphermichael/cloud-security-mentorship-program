# Theory: network segmentation and private access

Read sections 1 to 3 before lab part 1, section 4 before part 2 and section 5 before part 3. Vendor facts were checked on 28 December 2026.

## 1. Start from the flows

A weak design begins with subnets and asks later what should be allowed. A strong one begins with a list of flows:

| From | To | Port | Why |
| --- | --- | --- | --- |
| Visitors | Load balancer | 443 | They book tickets |
| Load balancer | Application | 8443 | It passes requests on |
| Application | Database | 5432 | It reads and saves bookings |
| Application | S3 | 443 | It reads ticket templates |

Everything that is not on the list is denied. If nobody can say why a flow exists, it does not go on the list.

**Segmentation** puts systems with different needs or risks into separate parts, with controls between them. Its purpose is to limit **lateral movement**: what an attacker can reach after breaking into one part.

## 2. What makes something reachable

In AWS, a server can be reached from the internet only when all of these are true:

1. It has a public address.
2. Its subnet has a route to an internet gateway.
3. Its security group allows the source and port.
4. The network ACL, if someone changed it, allows the traffic in both directions.

```mermaid
flowchart LR
    V[Visitors] -->|443| IG[Internet gateway]
    subgraph VPC
        IG --> LB
        subgraph Public tier
            LB[Load balancer]
        end
        subgraph Application tier
            API[Booking application]
        end
        subgraph Data tier
            DB[(Database)]
        end
        LB -->|8443| API
        API -->|5432| DB
        API -->|443| EP[S3 gateway endpoint]
    end
    EP --> S3[(Ticket templates)]
```

Reading the diagram:

- **Components:** three tiers, each with its own subnets, route table and security group.
- **Trust boundaries:** the internet gateway, and the edge of each tier.
- **Data flow:** inwards only, one tier at a time. The database starts no connections.
- **Controls:** one rule for each flow, no public address below the first tier, and an endpoint policy that names the buckets.
- **Dependencies and failure:** each tier needs a second zone. If a rule is removed by mistake, that flow stops, so rules are changed through reviewed code.

One control is enough to block traffic, but do not depend on only one. If the database has no public address, no internet route **and** a narrow rule, a single mistake does not expose it.

## 3. Security groups

[AWS security groups](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html) contain only allow rules, and all of them apply together. They are **stateful**: if a request is allowed, so is its answer.

### Name groups, not addresses

A rule can name another security group as its source. "Allow 8443 from the load balancer's group" stays right when servers come and go. "Allow 8443 from 10.40.0.0/16" also admits everything else in the network, including the machine that an attacker just took over.

### Mistakes that reviews miss

| Mistake | Why it is missed |
| --- | --- |
| Ports `20-30` open | A search for "port 22" does not find it |
| Open to `::/0` only | People look for `0.0.0.0/0` |
| All ports and protocols | The port field is empty, so a simple check skips it |
| Two harmless groups on one server | Rules add up across groups |
| All outbound traffic allowed | It is the default, so nobody looks at it |

### Outbound rules matter

New security groups allow all outbound traffic. After a break-in, that is how the attacker fetches tools and sends data out. Limiting it takes work, because you have to know what the system needs. Start with databases, which usually need nothing.

Security groups do not filter some traffic, including requests to Amazon's DNS server. DNS can carry data out, so it needs its own controls, such as Route 53 Resolver DNS Firewall.

### Administration without open ports

A bastion host with SSH open to the internet is one more system to patch and watch. AWS Systems Manager Session Manager, Azure Bastion and Google Cloud's Identity-Aware Proxy give access through identity, without an inbound rule from the internet. They also record who connected.

## 4. Rules in Azure and Google Cloud

These behave differently from AWS, so AWS habits lead to mistakes.

| | AWS security group | [Azure NSG](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview) | [Google Cloud VPC firewall](https://docs.cloud.google.com/firewall/docs/firewalls) |
| --- | --- | --- | --- |
| Deny rules | No | Yes | Yes |
| Order | None, all apply | Lowest number first, stops at a match | Lowest number wins. On a tie, deny wins. |
| Attached to | Network interface | Subnet, network interface or both | Network, limited by tags or service accounts |
| Inbound by default | Denied | Allowed from the virtual network, denied from elsewhere | Denied |
| Outbound by default | Allowed | Allowed to the internet | Allowed |
| Stateful | Yes | Yes | Yes |

Three traps:

- **In Azure, subnets can reach each other by default.** The rule `AllowVnetInBound` has priority 65000. Creating subnets does not segment anything until you add a deny rule with a lower number.
- **A deny rule does nothing if an allow rule has a lower number.** Someone adds a "temporary" allow at 110, and the careful deny at 300 no longer matters for that source.
- **Google Cloud's default network allows SSH and RDP from anywhere.** Create your own network instead.

In Google Cloud, prefer service accounts to network tags as targets when the boundary matters. Anyone who can edit an instance can change its tags.

## 5. Private access and web traffic

### Private endpoints

Cloud services such as S3 have public addresses. Without an endpoint, a private server needs an internet path to use them, usually through a NAT gateway. That same path reaches everything else on the internet.

| Type in AWS | Works for | Cost | How |
| --- | --- | --- | --- |
| Gateway endpoint | S3 and DynamoDB | [No extra charge](https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html) | A route in the route table |
| Interface endpoint | Most services | Per hour and per GB | A private address in your subnet, with a security group |

Azure Private Link and Google Cloud Private Service Connect serve the same purpose.

**An endpoint is also a door.** By default it reaches every bucket in the region, including an attacker's. Attach an endpoint policy that names your own. You can also make a bucket refuse requests that do not come through your endpoint. Be careful: that can lock out administrators and other AWS services too.

### Web application firewall

A network rule cannot tell a booking from an attack, because both arrive on port 443. A **WAF** reads the request. It can block common attack patterns, limit the rate for each client, and buy time to repair a flaw.

It does not repair the flaw. Attackers find ways around patterns, and patterns also block real customers. So work in this order:

1. Add the rule in **count** mode. It records matches and blocks nothing.
2. Study the matches for days that represent normal use.
3. Correct the rule where it hits real users.
4. Switch to **block**, watch closely, and know how to switch back.

In an [AWS WAF log](https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html), `action` says what happened to the request and `terminatingRuleId` says which rule decided. It is `Default_Action` when none did. Matches in count mode are under `nonTerminatingMatchingRules`, and the query string is in `args`. A tool that reads the wrong field finds no attacks and reports that all is well.

The log does not show whether an attack **worked**. For that you need the application's own logs.

## Key points

- Write the flows first. Deny the rest.
- Check the address, the route and the rule. Look for ranges, `::/0` and "all".
- Name security groups in rules, not wide address ranges.
- Azure subnets are open to each other until you close them.
- Give endpoints a policy, and test WAF rules in count mode.
