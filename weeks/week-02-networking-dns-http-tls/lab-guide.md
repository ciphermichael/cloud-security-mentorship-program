# Lab guide: follow a request

<!-- lab: labs/week-02-networking -->

Harbourline is moving its booking system to the cloud. Before the move you will plan part of its network, then practise finding faults with services that run on your own computer.

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | Plan addresses | None | Free |
| 2 | Look up names | None | Free |
| 3 | Read HTTP responses | None | Free |
| 4 | Inspect certificates | None | Free |
| 5 | Read a packet capture | None | Free |

```mermaid
flowchart LR
    subgraph PC[Your computer]
        T[curl, openssl] -->|127.0.0.1:8080| H[HTTP service]
        T -->|127.0.0.1:8443-8445| S[TLS services]
        CA[Lab authority] -. signs .-> S
        P[tcpdump] --> F[(capture.pcap)]
    end
    D[dig] -->|part 2 only| R[Public DNS]
```

The services listen on `127.0.0.1`, so nobody else can reach them. Only part 2 uses the internet, for ordinary DNS lookups. **Use these tools only on your own computer or where you have written permission.**

The commands in parts 1, 3, 4 and 5 are tested automatically on Ubuntu. Column spacing may differ on your computer.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. macOS already has the other tools. On Ubuntu and WSL:

```bash
sudo apt update
sudo apt install curl openssl dnsutils tcpdump
```

From the repository root:

```bash
cd labs/week-02-networking
```

## Part 1: plan addresses

Harbourline's network is `10.40.0.0/16`. Python's `ipaddress` module will check your arithmetic, but do each question on paper first.

**1. How many addresses are in a `/26`, and which addresses does `10.40.16.64/26` cover?**

<!-- run -->

```bash
python - <<'PY'
import ipaddress
network = ipaddress.ip_network("10.40.16.64/26")
print(network.num_addresses, network[0], network[-1])
PY
```

<!-- output -->

```text
64 10.40.16.64 10.40.16.127
```

**2. Do these two networks overlap?** The office uses `10.40.0.0/20`, and someone proposes `10.40.8.0/24` for the application.

<!-- run -->

```bash
python - <<'PY'
import ipaddress
office = ipaddress.ip_network("10.40.0.0/20")
print(office.overlaps(ipaddress.ip_network("10.40.8.0/24")), office[-1])
PY
```

<!-- output -->

```text
True 10.40.15.255
```

**3. Can one firewall rule cover both of these subnets?** Compare `10.40.18.0/24` with `10.40.19.0/24`, and then `10.40.19.0/24` with `10.40.20.0/24`.

<!-- run -->

```bash
python - <<'PY'
import ipaddress
def join(*names):
    networks = [ipaddress.ip_network(name) for name in names]
    print([str(n) for n in ipaddress.collapse_addresses(networks)])
join("10.40.18.0/24", "10.40.19.0/24")
join("10.40.19.0/24", "10.40.20.0/24")
PY
```

<!-- output -->

```text
['10.40.18.0/23']
['10.40.19.0/24', '10.40.20.0/24']
```

Both pairs are neighbours, but only the first joins. Explain why in your notes.

<details>
<summary>Answer</summary>

A `/23` must start at an even number in the third part of the address. `18` and `19` share the same first 23 bits. `19` and `20` do not, so no single `/23` holds exactly those two.

</details>

**4. Size a subnet.** The application needs 900 addresses in one AWS subnet. Which is the smallest prefix that fits, after AWS's five reserved addresses?

<details>
<summary>Answer</summary>

`/22`, with 1,024 addresses and 1,019 usable. A `/23` has only 507.

</details>

## Part 2: look up names

Your answers will differ from other people's, because records change.

```bash
dig example.com A
dig +short example.com NS
dig +short example.com TXT
dig does-not-exist.example.com | grep status
dig +trace example.com
```

Record these in your notes:

1. The TTL in the first answer. Run the command again after a few seconds. Did it fall? Why?
2. The status for the name that does not exist.
3. In the `+trace` output, the three levels of servers that were asked. Some networks block this command. If yours does, say so.

## Part 3: read HTTP responses

**1. Start the lab services** in the background.

<!-- run -->

```bash
python service.py lab >service.log 2>&1 &
service=$!
curl --silent --retry 20 --retry-delay 1 --retry-connrefused http://localhost:8080/
```

<!-- output -->

```text
Harbourline
```

**2. Compare status codes.** Predict each one from the theory table before you run this.

<!-- run -->

```bash
for path in / /old /account /private /missing /error; do
  curl --silent --output /dev/null --write-out "%{http_code} $path\n" "http://localhost:8080$path"
done
```

<!-- output -->

```text
200 /
301 /old
401 /account
403 /private
404 /missing
500 /error
```

**3. Follow a redirect.** `-i` shows the headers, and `-L` follows the redirect.

<!-- run -->

```bash
curl --silent -i http://localhost:8080/old | grep '^Location'
curl --silent -L http://localhost:8080/old
```

<!-- output -->

```text
Location: /
Harbourline
```

**4. Review a cookie.** What is missing from this one, and what could happen because of it?

<!-- run -->

```bash
curl --silent -i http://localhost:8080/login | grep '^Set-Cookie'
```

<!-- output -->

```text
Set-Cookie: session=abc123; Path=/
```

<details>
<summary>Answer</summary>

`Secure`, `HttpOnly` and `SameSite` are all missing. The cookie would be sent over plain HTTP, where someone on the network could read it. A script injected into the page could steal it. Some requests started by other sites could carry it. The value should also be long and random.

</details>

**5. Connect to a port where nothing listens.**

<!-- run -->

```bash
curl --silent http://localhost:8099/ || echo "exit code $?"
```

<!-- output -->

```text
exit code 7
```

It fails at once. How would this look if a firewall were dropping the traffic instead?

## Part 4: inspect certificates

The lab made its own certificate authority in `certs/ca.pem`. **Never add it to your browser or system.** You will name it on the command line instead.

**1. Connect without trusting the lab authority, then with it.**

<!-- run -->

```bash
curl --silent https://localhost:8443/ || echo "exit code $?"
curl --silent --cacert certs/ca.pem https://localhost:8443/
```

<!-- output -->

```text
exit code 60
Harbourline
```

Exit code 60 means that curl could not verify the certificate. The certificate is the same in both cases. Only your trust in its issuer changed.

**2. Try the other two services.** Both are signed by the lab authority, yet both fail.

<!-- run -->

```bash
for port in 8444 8445; do
  curl --silent --cacert certs/ca.pem "https://localhost:$port/" || echo "$port exit code $?"
done
```

<!-- output -->

```text
8444 exit code 60
8445 exit code 60
```

**3. Find the reasons.** Run each command again with `-v` in place of `--silent`, and read the error. Then look at the certificates:

```bash
openssl s_client -connect localhost:8444 </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates
openssl s_client -connect localhost:8445 </dev/null 2>/dev/null | openssl x509 -noout -text | grep DNS:
```

<details>
<summary>Answer</summary>

- Port 8444: the certificate's end date is ten days ago. It has expired.
- Port 8445: the certificate is for `old.harbourline.example`, not `localhost`. The name does not match.

Both could be the result of a forgotten task. Both could also be an attack: a wrong name is what you would see if someone redirected your traffic to their own server. The client cannot tell the difference, so it must refuse.

</details>

**4. See what `-k` really does.**

<!-- run -->

```bash
curl --silent -k https://localhost:8445/
```

<!-- output -->

```text
Harbourline
```

It "works". In your notes, write what you would say to a colleague who puts `-k` in a deployment script.

**5. Stop the services.**

<!-- run -->

```bash
kill "$service"
wait "$service" 2>/dev/null
curl --silent http://localhost:8080/ || echo "stopped"
```

<!-- output -->

```text
stopped
```

## Part 5: read a packet capture

This capture is synthetic, so you do not need special permission to read it.

<!-- run -->

```bash
python make_capture.py
tcpdump -t -n -r capture.pcap 'udp port 53' 2>/dev/null
```

<!-- output -->

```text
Created capture.pcap
IP 192.0.2.10.53100 > 192.0.2.53.53: 7+ A? booking.harbourline.example. (45)
IP 192.0.2.53.53 > 192.0.2.10.53100: 7 1/0/0 A 198.51.100.20 (61)
```

The first line is the question, and the second is the answer.

**1. Find the handshake.**

<!-- run -->

```bash
tcpdump -t -n -r capture.pcap 'tcp port 80' 2>/dev/null | head -n 3 | cut -d , -f 1
```

<!-- output -->

```text
IP 192.0.2.10.50100 > 198.51.100.20.80: Flags [S]
IP 198.51.100.20.80 > 192.0.2.10.50100: Flags [S.]
IP 192.0.2.10.50100 > 198.51.100.20.80: Flags [.]
```

`S` is SYN, `S.` is SYN-ACK and `.` is ACK.

**2. Find the password.** This request used HTTP without TLS.

<!-- run -->

```bash
tcpdump -A -n -r capture.pcap 'tcp port 80' 2>/dev/null | grep Authorization
python -c 'import base64; print(base64.b64decode("bWF5YTpOb3QtQS1SZWFsLVBhc3N3b3Jk").decode())'
```

<!-- output -->

```text
Authorization: Basic bWF5YTpOb3QtQS1SZWFsLVBhc3N3b3Jk
maya:Not-A-Real-Password
```

You needed no key. Anyone between the client and the server could do this.

**3. Compare two failures.**

<!-- run -->

```bash
tcpdump -t -n -r capture.pcap 'tcp port 5432 or tcp port 8080' 2>/dev/null | cut -d , -f 1
```

<!-- output -->

```text
IP 192.0.2.10.50200 > 198.51.100.20.5432: Flags [S]
IP 192.0.2.10.50200 > 198.51.100.20.5432: Flags [S]
IP 192.0.2.10.50200 > 198.51.100.20.5432: Flags [S]
IP 192.0.2.10.50300 > 198.51.100.20.8080: Flags [S]
IP 198.51.100.20.8080 > 192.0.2.10.50300: Flags [R.]
```

Say what happened on each port, and what you would check next.

<details>
<summary>Answer</summary>

- **5432:** three attempts and no answer. A firewall or security group is probably dropping the traffic, or there is no route. Check the rules and routes.
- **8080:** the server answered with a reset. The network path works, but nothing is listening there. Check that the service is running and on which port.

A capture from the client's side cannot tell you which device dropped the packets.

</details>

## Clean up

<!-- run -->

```bash
rm -rf certs capture.pcap service.log
ls
```

<!-- output -->

```text
assignment
certs.py
check_plan.py
make_capture.py
service.py
```

If you see `__pycache__` as well, you can ignore it.

## Evidence to keep

- Your address calculations from part 1, with your reasoning
- Your DNS notes from part 2
- The cookie review, and the reason that each certificate was rejected
- Your reading of the two failures in part 5
- Your answers to the questions in the text

## Further challenges

- Use `openssl s_client -showcerts` on a public site you use. How many certificates does it send, and which one does your computer already trust?
- Change `service.py` so that the login cookie is safe, and prove it with `curl`.
- Write a script that warns when a certificate expires within 14 days.
