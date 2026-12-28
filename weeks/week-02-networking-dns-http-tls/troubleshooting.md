# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## Setup and services

| Symptom | Cause | Fix |
| --- | --- | --- |
| `No module named 'cryptography'` | The virtual environment is not active | Run `source .venv/bin/activate` from the repository root |
| `Address already in use` | An earlier copy of the service is still running, or another program uses the port | Find it with `ss -ltnp` or `lsof -nP -iTCP -sTCP:LISTEN`. Stop it only if you started it. |
| `certs/ca.pem` is not found | The services have not been started, or you are in another folder | Go to `labs/week-02-networking` and start them |
| A certificate that worked last month is rejected | The lab certificates last 30 days | Stop the services, delete `certs` and start again |
| `dig: command not found` | It is not installed | `sudo apt install dnsutils` on Ubuntu |

## curl

| Exit code | Meaning | Look at |
| --- | --- | --- |
| 6 | The name could not be resolved | DNS |
| 7 | Could not connect | Port and service |
| 28 | Timed out | Firewall and route |
| 35 | TLS could not start | Is it really an HTTPS port? |
| 47 | Too many redirects | The `Location` header at each step |
| 60 | The certificate was not accepted | Name, dates and issuer |

curl shows no output when you use `--silent` and the request fails. Add `--show-error` to see why.

## DNS

| Symptom | Cause | Fix |
| --- | --- | --- |
| `dig` times out | The network blocks DNS to outside servers | Use the default resolver, without `@8.8.8.8` |
| You see an old address | The answer is still cached | Wait for the TTL, or ask an authoritative server directly |
| `dig` works but the browser does not | The browser may use another resolver or a hosts file | Compare with `curl -v` |

## tcpdump

| Symptom | Cause | Fix |
| --- | --- | --- |
| `You don't have permission to capture` | You left out `-r` and tried a live capture | Add `-r capture.pcap` |
| `Permission denied` when reading the file on Ubuntu | A system rule limits which files tcpdump can open | Keep the file name ending in `.pcap`, inside your home folder |
| No output | The filter matches nothing | Remove the filter, then add it again piece by piece |

## Plan checker

| Symptom | Cause | Fix |
| --- | --- | --- |
| `has host bits set` | The address is not the start of the network | `10.40.16.10/26` should be `10.40.16.0/26` |
| `do not join into one block` | The two subnets do not share a larger network | Start the first one at a multiple of their combined size |
| `Expecting ',' delimiter` | The JSON is not valid | Run `python -m json.tool assignment/plan.json` to find the line |

If you are still stuck, open an issue with the command, the full error and what you have tried. Remove private names and addresses first.
