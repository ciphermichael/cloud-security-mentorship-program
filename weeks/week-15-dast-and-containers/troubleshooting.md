# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## The shop and the scanner

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Address already in use` | The shop is still running, or another program uses port 8015 | Stop it with `kill %1`, or start with `PORT=8016 python shop/server.py` and use this port for the scan |
| `Connection refused` | The shop is not running | Look into `server.log` |
| `only http addresses on this computer are allowed` | `probe.py` protects you | Use `http://127.0.0.1:8015`. Do not remove this check. |
| `error: server.py stopped` | A mistake in your code | Start it by hand, and read the error |
| `the status is 500` in a check | An exception in your code | The details are in the terminal if you log them |
| The search check fails although you escape | You escape twice, or in the wrong place | The page should hold `&lt;script&gt;`, and not `&amp;lt;` |

## Docker

| Symptom | Cause | Fix |
| --- | --- | --- |
| `No such file or directory: 'docker'` | Docker is not installed or not in your `PATH` | Install it, or skip to the written questions |
| `Cannot connect to the Docker daemon` | Docker is not running | Start Docker Desktop, or the service on Linux |
| `permission denied` for `docker.sock` | Your Linux user may not use Docker | See the [steps after installation](https://docs.docker.com/engine/install/linux-postinstall/). Members of the group `docker` are as powerful as root. |
| `The container name ... is already in use` | An earlier try is still there | `docker rm --force week15-registry week15-shop` |
| `exec: "python": not found` in the small image | The entry point is already Python | `CMD` holds only `["server.py"]` |
| `no answer after ten seconds` | The program listens on 127.0.0.1 inside the container | Set `HOST=0.0.0.0` in the image. Publish the port only on 127.0.0.1. |

## cosign

| Symptom | Cause | Fix |
| --- | --- | --- |
| `unknown flag: --signing-config` | cosign is too old | Use version 3.1 or later |
| It asks whether to upload to a public log | The signing configuration is missing | Answer no, and use `--signing-config signing.json` |
| `no signatures found` for your own image | You signed another digest | Compare `echo "$IMAGE"` with the image that you check. In a new terminal, `$IMAGE` is empty. |
| `--insecure-ignore-tlog has been deprecated` | An older instruction | Use `--rekor-threshold=0` |

If you are still stuck, open an issue with the command, the full error and what you have tried. Never paste a private key.
