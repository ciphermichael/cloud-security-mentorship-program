# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** A security group allows ports 20 to 30 from `::/0`. What is exposed?

- A. Nothing, because `::/0` is not a real address
- B. SSH, to every IPv6 address, if the server has a public IPv6 address and a route
- C. SSH, to every IPv4 and IPv6 address
- D. Only port 20

**2.** An AWS security group has one rule that allows 443 from anywhere. You want to block one address. What do you do in that security group?

- A. Add a deny rule above it
- B. Add a deny rule with a lower number
- C. You cannot. Use another control, such as a network ACL or a WAF.
- D. Add the address to the outbound rules

**3.** An Azure NSG has "allow 22 from 203.0.113.0/24" at 110 and "deny 22 from Internet" at 300. What happens to 203.0.113.9?

- A. Allowed
- B. Denied, because deny always wins
- C. Denied, because 300 is higher
- D. Both rules apply, so it is logged only

**4.** You create two subnets in an Azure virtual network with new NSGs and no rules of your own. Can a machine in one reach the other?

- A. No, inbound traffic is denied by default
- B. Yes, because of a default rule
- C. Only on port 443
- D. Only if a route is added

**5.** What does an S3 gateway endpoint without a custom policy allow?

- A. Only buckets in your account
- B. Only reading
- C. Nothing until you add one
- D. Any bucket that the caller's permissions and the bucket allow, including other accounts' buckets

## Short answers

**6.** Why is a security group a better source for a rule than the VPC's address range?

**7.** What is count mode, and why use it first?

## Scenarios

**8.** A web server is broken into. Its security group allows all outbound traffic. Name two things the attacker can do because of that, and one difficulty in fixing it.

**9.** A colleague wants to open SSH to `0.0.0.0/0` for one afternoon so that a supplier can help. What do you suggest?

## Troubleshooting

**10.** You add a gateway endpoint for S3. Servers in the application subnet still use the NAT gateway for S3. What do you check?

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **B.** Port 22 is inside the range. `::/0` means every IPv6 address, and a check that looks only for `0.0.0.0/0` misses it.
2. **C.** Security groups have no deny rules. This is a real difference from Azure and Google Cloud.
3. **A.** Azure stops at the first match, and 110 comes before 300.
4. **B.** `AllowVnetInBound`, at priority 65000, allows it. Add your own deny to segment them.
5. **D.** The default endpoint policy allows full access. An attacker with a foothold could copy data to their own bucket through your private path.
6. The rule follows the servers that hold that role, however many there are. A range also admits everything else in the network, including a machine that has been taken over.
7. The rule records matches without blocking. You can then see which real users it would have stopped and correct it.
8. They can download tools, send data out or keep a connection to their own server. The difficulty is finding out what the application really needs. Use flow logs and DNS logs, then close the rest in steps.
9. Do not open it. Offer access through identity, such as Session Manager, with a named account, a time limit and a record. If nothing else is possible, allow only the supplier's address, with an owner and an automatic end, and check that it was removed.
10. Is the endpoint associated with the route table that this subnet uses? Is the bucket in the same region, since the endpoint's route covers only that region's addresses? Has a more specific route been added for those addresses? Does the application use IPv6 when the endpoint is only for IPv4?

</details>
