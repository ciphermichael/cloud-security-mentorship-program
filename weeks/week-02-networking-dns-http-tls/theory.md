# Theory: networking, DNS, HTTP and TLS

Read each section before the lab part named in the [schedule](README.md#schedule).

## 1. The path of a request

You type `https://booking.harbourline.example` and press Enter. This is what happens:

```mermaid
sequenceDiagram
    participant B as Browser
    participant D as DNS resolver
    participant S as Server
    B->>D: What is the address of booking.harbourline.example?
    D-->>B: 198.51.100.20
    B->>S: TCP: may I connect to port 443?
    S-->>B: TCP: yes
    B->>S: TLS: prove who you are
    S-->>B: Certificate, then encryption starts
    B->>S: HTTP: GET /
    S-->>B: HTTP: 200 OK
```

Each step needs the one before it. That gives you a method for any fault: **find the first step that fails.**

| Step | Test | Typical fault |
| --- | --- | --- |
| Name | `dig booking.harbourline.example` | Wrong or missing record |
| Route and port | `curl -v`, `nc -vz host 443` | Firewall, wrong port, service not running |
| TLS | `openssl s_client` | Expired certificate, wrong name, unknown issuer |
| HTTP | `curl -i` | Redirect, sign-in, permission, application error |

Do not start by changing settings. A change made without a diagnosis often adds a second fault.

## 2. Addresses and subnets

An IPv4 address has 32 bits. **CIDR** notation says how many of them are fixed: in `10.40.0.0/16` the first 16 are fixed, which leaves 16 bits, or 65,536 addresses.

| Prefix | Addresses | Usable in an AWS subnet |
| --- | --- | --- |
| `/16` | 65,536 | 65,531 |
| `/20` | 4,096 | 4,091 |
| `/22` | 1,024 | 1,019 |
| `/24` | 256 | 251 |
| `/26` | 64 | 59 |
| `/28` | 16 | 11 |

A smaller number means a larger network, and each step doubles or halves it. AWS reserves [five addresses in every subnet](https://docs.aws.amazon.com/vpc/latest/userguide/subnet-sizing.html), so a `/28` holds 11 devices, not 16.

Three ranges are for private use and are not routed on the internet: `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`. A private address is **not** a security control. Anything already inside the network can reach it.

### Plan before you build

- **Avoid overlaps.** Two networks with the same addresses cannot be connected without translation. Check the office, partners and other cloud networks first.
- **Leave room.** Changing the range of a running network usually means rebuilding it.
- **Keep related subnets together.** If two subnets join into one larger block, one rule covers both. Fewer rules mean fewer mistakes.
- **Separate by purpose.** Put public entry points, applications and data in different subnets, so that each can have its own rules.

### Routing

A route table says where to send traffic for each range. The most specific match wins. In a cloud network, a subnet is "public" because its route table sends `0.0.0.0/0` to an internet gateway. Its name does not make it public or private.

## 3. Names

DNS turns names into addresses. Your computer asks a **resolver**, which asks the servers responsible for the name and remembers the answer for the time given in the record, its **TTL**.

| Record | Holds |
| --- | --- |
| `A`, `AAAA` | An IPv4 or IPv6 address |
| `CNAME` | Another name |
| `MX` | Mail servers |
| `TXT` | Text, often used to prove ownership or to secure email |
| `NS` | The servers responsible for the zone |

Two results are often confused. **NXDOMAIN** means that the name does not exist. An empty answer with **NOERROR** means that the name exists but has no record of that type.

DNS matters to security in several ways:

- **Takeover.** If a `CNAME` points to a cloud resource that was deleted, someone else may be able to create it and receive your visitors. Remove the DNS record before the resource.
- **Exposure.** Public names such as `admin-test` tell strangers what you run.
- **Evidence.** DNS logs show which names a compromised machine looked up.

## 4. Connections and HTTP

TCP opens a connection with three packets: SYN, SYN-ACK and ACK. What comes back tells you a lot:

| You send SYN and get | Likely meaning | curl says |
| --- | --- | --- |
| SYN-ACK | Something is listening | Connects |
| RST | The host answers, but nothing listens on that port | `Connection refused`, at once |
| Nothing | A firewall drops it, or the host is down | A timeout, after a long wait |

In AWS, a security group that does not allow the traffic drops it silently. So a **timeout** suggests a network rule or route, and a **refusal** suggests that the service is not running or uses another port.

HTTP is a request and a response. The first digit of the status code tells you whose turn it is to act:

| Code | Meaning | Ask |
| --- | --- | --- |
| 200 | Success | Is the content right? |
| 301, 302 | Go somewhere else | Where does `Location` point? |
| 401 | Not signed in | Should this need a sign-in? |
| 403 | Signed in or known, but not allowed | Which rule refused? |
| 404 | Not found | Is the path right? |
| 500 | The application failed | What do its logs say? |
| 502, 503, 504 | The server in front could not get an answer | Is the service behind it running? |

A 401 or 403 may be correct behaviour. Before you "fix" it, find out what the page is meant to do.

### Cookies

A session cookie proves that you signed in, so stealing it is as good as stealing the password for a while. It should carry three attributes: `Secure` (sent only over HTTPS), `HttpOnly` (scripts cannot read it) and `SameSite` (limits when other sites can cause it to be sent).

## 5. TLS

TLS gives three things: the traffic is **private**, changes to it are **detected**, and the server **proves its name**. The last is done with a certificate.

A client accepts a certificate only if all of these are true:

1. The name in the address bar is in the certificate's **subject alternative names**.
2. Today is between its start and end dates.
3. It was signed by an authority the client trusts, directly or through a chain.
4. The server proves that it holds the private key.

```mermaid
flowchart TB
    T[Trusted authority<br>already on your computer] -->|signs| I[Intermediate authority<br>sent by the server]
    I -->|signs| C[Server certificate<br>booking.harbourline.example]
    K[Private key<br>stays on the server] -.->|proves ownership of| C
```

Reading the diagram:

- **Trust boundary:** your computer's list of trusted authorities. Whoever can add to it can impersonate any site to you.
- **Controls:** short lifetimes, automatic renewal, and strict protection of the private key.
- **Failure:** if the server does not send the intermediate certificate, some clients fail and others work. If renewal is manual, someone will forget it.

**The padlock does not mean that a site is honest.** It means that you have a private connection to the name shown. A criminal can get a valid certificate for a name they own.

**Never fix a certificate error by turning off the check.** `curl -k` and `verify=False` accept any certificate, including an attacker's. The connection is still encrypted, but you do not know to whom.

## 6. Packet captures

A capture records what crossed a network. It is the strongest evidence of what was sent, and it is sensitive for the same reason: it may hold passwords and personal data.

- Capture only on systems that you own or are authorised to monitor.
- Filter as narrowly as you can, and delete captures when you have finished.
- With TLS you still see addresses, ports, times and sizes, and often the server's name, but not the content.

HTTP basic authentication sends the user name and password encoded in Base64. **Encoding is not encryption.** Anyone can reverse it without a key.

Cloud networks also offer **flow logs**. These record who talked to whom, on which port and whether it was allowed, but not the content. You will use them in week 9.

## 7. How this maps to the cloud

| Concept | AWS | Azure | Google Cloud |
| --- | --- | --- | --- |
| Private network | VPC | Virtual network | VPC network |
| Subnet covers | One Availability Zone | The region | The region |
| Rules on a workload | Security group | Network security group | Firewall rules |
| DNS | Route 53 | Azure DNS | Cloud DNS |
| Traffic records | VPC Flow Logs | Virtual network flow logs | VPC Flow Logs |

The differences matter in design. An AWS VPC belongs to one region, and a Google Cloud VPC network spans regions. Week 6 covers this in detail.

## Key points

- Find the first step that fails: name, connection, TLS, then HTTP.
- A timeout suggests a rule or route. A refusal suggests the service.
- Private addresses and TLS padlocks prove less than people think.
- Plan addresses before you build, because they are hard to change.
- Fix the certificate. Do not switch off the check.
