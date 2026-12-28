# Resources

Links were checked on 28 December 2026. Start with the entries marked **Core**.

## Networking

- **Core:** [AWS: subnet CIDR blocks](https://docs.aws.amazon.com/vpc/latest/userguide/subnet-sizing.html), including the five reserved addresses
- **Core:** [Python `ipaddress` module](https://docs.python.org/3.12/library/ipaddress.html)
- [RFC 1918: private addresses](https://www.rfc-editor.org/rfc/rfc1918)
- [RFC 5737: addresses reserved for documentation](https://www.rfc-editor.org/rfc/rfc5737), which this lab uses

## DNS

- **Core:** [Cloudflare: what is DNS?](https://www.cloudflare.com/learning/dns/what-is-dns/)
- [Microsoft: prevent dangling DNS entries and subdomain takeover](https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover)

## HTTP and TLS

- **Core:** [MDN: overview of HTTP](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Overview)
- **Core:** [MDN: transport layer security](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Transport_Layer_Security)
- [MDN: using HTTP cookies](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cookies)
- [curl: SSL certificate verification](https://curl.se/docs/sslcerts.html)
- [Mozilla: recommended TLS settings for servers](https://wiki.mozilla.org/Security/Server_Side_TLS)

## Packet capture

- [tcpdump manual](https://www.tcpdump.org/manpages/tcpdump.1.html)
- [MITRE ATT&CK T1040: network sniffing](https://attack.mitre.org/techniques/T1040/)

## Going further

- After you submit the assignment, read [`service.py`](../../labs/week-02-networking/service.py) and [`certs.py`](../../labs/week-02-networking/certs.py). See how each fault was made.
- Draw the path of a request to a site you own, with every step in section 1 of the theory.
