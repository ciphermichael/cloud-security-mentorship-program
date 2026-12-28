# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## `reach.py`

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Expecting ',' delimiter` | The JSON is not valid | Run `python -m json.tool booking/network.json` to find the line |
| `is not a range or a security group` | A name is misspelt, or a range is not valid | Group names must match exactly. A range must start at the first address of the network. |
| `its address is not in its subnet` | You changed a subnet's range or moved a host | Change the host's address too |
| `no outbound rule on ...` for a flow that must work | You closed the way out of the first system | A flow inside the VPC needs a rule at both ends |
| A5 stays wrong with `through the internet path` | S3 is still reached through NAT | Add the `s3` route with `gateway-endpoint` |
| A5 fails with `no outbound rule` | The application cannot use S3's addresses | Add an outbound rule to `s3` on port 443 |

## `priority.py`

| Symptom | Cause | Fix |
| --- | --- | --- |
| Your prediction differs | You may have read the rules from top to bottom | Sort them by number first. The files are not in order. |
| A service tag is confusing | `VirtualNetwork` and `Internet` cover different addresses | An address inside `network` is never `Internet` in this model |

## Terraform

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Failed to query available provider packages` | No internet access, or a proxy blocks it | Check that you can open `registry.terraform.io` |
| `does not match any of the checksums` | A different provider version, or an altered download | Run `git restore .terraform.lock.hcl` and `terraform init` again. Do not delete the lock file to get past this. |
| `mock_provider` is not expected here | Terraform is older than 1.7 | Install 1.9 or later |
| `No valid credential sources found` during a test | The test file was changed and has lost its mock provider | Run `git restore tests` |
| `No value for required variable` in part 5 | `bucket_names` is missing | Add the `-var` option from the guide |

## Live network

Work through these in order when a connection fails:

1. Does the name resolve to the address that you expect?
2. Is there a route from the source to the target, and back?
3. Does the source's security group allow the traffic out?
4. Does the target's security group allow it in?
5. Has anyone changed the network ACLs?
6. Is the service listening on that port?

AWS Reachability Analyzer checks several of these for you. It has a charge for each analysis.

If you are still stuck, open an issue with the command, the full error and what you have tried. Remove account IDs and addresses first.
