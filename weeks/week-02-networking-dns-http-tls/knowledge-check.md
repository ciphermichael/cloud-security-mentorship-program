# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** How many devices can you place in an AWS subnet with the range `10.0.5.0/27`?

- A. 32
- B. 30
- C. 27
- D. 24

**2.** `curl` reports `Connection refused` immediately. What is most likely?

- A. A security group is dropping the traffic
- B. The DNS name does not exist
- C. The host is reachable, but nothing listens on that port
- D. The certificate has expired

**3.** What does a valid certificate for `harbourline-refunds.example` prove?

- A. Harbourline owns the site
- B. The site is safe to use
- C. You are connected to the holder of that name
- D. The server has no malware

**4.** Which cookie attribute stops a script on the page from reading the cookie?

- A. `Secure`
- B. `HttpOnly`
- C. `SameSite`
- D. `Path`

**5.** What makes an AWS subnet public?

- A. Its name contains "public"
- B. Its route table sends internet traffic to an internet gateway
- C. It uses addresses outside the private ranges
- D. It has no security group

## Short answers

**6.** What is the difference between NXDOMAIN and NOERROR with an empty answer?

**7.** A colleague says that the password is safe because it is Base64-encoded. Reply in one or two sentences.

## Scenarios

**8.** An application works from the office, but its connections to the database time out from a new cloud subnet. The database is running. Give three things to check, in order, with a reason for each.

**9.** A team deleted a cloud storage site last month but left the DNS `CNAME` in place. Why does this matter, and what should they do in future?

## Troubleshooting

**10.** An internal service works in your browser but a script fails with `unable to get local issuer certificate`. Someone suggests `verify=False`. What are two possible causes, and what is a better fix?

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **C.** A `/27` has 32 addresses, and AWS reserves five. B is the usual answer for a traditional network, where two are reserved.
2. **C.** A refusal is an answer, so the host was reached. A dropped packet gives a timeout. The other two fail at different steps.
3. **C.** It proves control of the name and nothing about honesty. This name could belong to a criminal who imitates Harbourline.
4. **B.** `Secure` limits it to HTTPS, and `SameSite` limits requests that other sites cause.
5. **B.** The route decides. An instance also needs a public address before the internet can reach it.
6. NXDOMAIN means the name does not exist at all. NOERROR with no answer means that the name exists but has no record of the type you asked for, such as `AAAA`.
7. A model answer: "Base64 is only a way of writing data, and anyone can reverse it without a key. The password is protected only if the connection uses TLS."
8. A timeout suggests that traffic is dropped, so check the path. First, the database's security group: does it allow the new subnet on the database port? Next, the route tables in both directions. Then network ACLs or a firewall between them, including the return traffic. DNS is less likely, because a wrong name usually fails differently, but confirm that it resolves to the private address.
9. Someone else may be able to create a resource with the same name and receive visitors and cookies meant for the company. Remove the DNS record before the resource, and regularly check for records that point to nothing.
10. The script may not trust the company's private authority although the browser does, or the server may not send its intermediate certificate, which some clients work around. Give the script the right CA file, or fix the server so that it sends the full chain. `verify=False` would accept an attacker's certificate too.

</details>
