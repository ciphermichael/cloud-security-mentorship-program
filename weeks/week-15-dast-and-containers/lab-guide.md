# Lab guide: scan a shop, pack it and sign it

<!-- lab: labs/week-15-dast-and-images -->

Harbourline has a small shop, written in a hurry before the summer. A consultant ran a scanner and wrote, "Eight findings, three high." You will find out which of them are true, what the scanner did not see, and how the shop can be delivered so that nobody can swap it on the way.

| Part | Task | Needs | Cost |
| --- | --- | --- | --- |
| 1 | Scan and confirm | Python | Free |
| 2 | Repair | Python | Free |
| 3 | Build a small image | Docker | Free |
| 4 | Sign and verify it | Docker, cosign | Free |
| 5 | Scan with ZAP | Docker | Free |

**Scan only this shop.** It runs on your computer, and `probe.py` refuses every other address. Scanning a system without written permission is a crime in many countries, and "I only wanted to look" is not a defence. See the [safe-use policy](../../SECURITY.md).

The commands and outputs are tested automatically on Ubuntu. Parts 3 to 5 have not been tested on macOS or Windows.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then:

```bash
cd labs/week-15-dast-and-images
```

For parts 3 to 5 install [Docker](https://docs.docker.com/get-started/get-docker/) and [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.1 or later. If you download cosign yourself, compare the checksum. If your computer cannot run Docker, do parts 1 and 2 and read the rest.

## Part 1: scan and confirm

**1. Start the shop** in the background. It listens only on your own computer:

<!-- run -->

```bash
python shop/server.py > server.log 2>&1 &
sleep 2
```

Open `http://127.0.0.1:8015` in your browser and look around for ten minutes. Do not read the code yet.

**2. Scan it:**

<!-- run -->

```bash
python probe.py http://127.0.0.1:8015
```

<!-- output -->

```text
high    /api/echo?text=  the mark comes back unchanged
high    /booking?id=  the mark comes back unchanged
high    /search?q=  the mark comes back unchanged
medium  /booking?id=  an error shows how the program works
medium  /leave?to=  sends the visitor to any address
low     /  cookie visitor lacks HttpOnly, SameSite
low     /  header Content-Security-Policy is missing
low     /  header X-Content-Type-Options is missing
8 finding(s) on 5 page(s): /, /api/echo, /booking, /leave, /search
```

**3. Confirm the first and the third finding by hand.** A scanner sees that its mark comes back. It does not know what your browser does with it:

<!-- run -->

```bash
curl -s "http://127.0.0.1:8015/search?q=%3Cb%3Ehello%3C/b%3E"; echo
curl -s -D - -o body.txt "http://127.0.0.1:8015/api/echo?text=%3Cb%3Ehello%3C/b%3E" | grep -i content-type
cat body.txt; echo
```

<!-- output -->

```text
<!doctype html><title>Ferry shop</title><h1>Ferry shop</h1><p>No ferry found for <b>hello</b></p>
Content-Type: application/json; charset=utf-8
{"text": "<b>hello</b>"}
```

Open both addresses in the browser. In which one do you see bold text? Use this to decide which finding is true, and explain the difference in one sentence.

**4. Confirm the finding for `/booking` too.** Its text is the same as for `/search`, but the reason is different. What does the page show, and to whom is it useful?

**5. Look for what the scanner missed.** You are not signed in. Look at someone else's booking:

<!-- run -->

```bash
curl -s "http://127.0.0.1:8015/booking?id=2"; echo
```

<!-- output -->

```text
<!doctype html><title>Ferry shop</title><h1>Ferry shop</h1><p>One car, 2 June</p>
```

No scanner reported this, because the answer looks normal. Then read `server.py` and find a page that no link leads to.

<details>
<summary>Check your confirmed list</summary>

| Finding | Confirmed? | Risk |
| --- | --- | --- |
| `/search?q=` sends back HTML | Yes, cross-site scripting | High |
| `/booking?id=` sends back the mark | Only inside an error page. It can also run in the browser. | Medium. The same repair removes both. |
| `/api/echo?text=` sends back the mark | No. The type is JSON, and the browser shows text. | None now. `nosniff` keeps it so. |
| `/leave?to=` leads anywhere | Yes. It helps people who write false mails. | Medium |
| `/booking` shows every booking to everybody | **Missed by the scanner** | **High** |
| `/debug` shows the environment, with its secrets | **Missed by the scanner** | **High** |

The consultant's report had one false alarm and missed the two worst faults.

</details>

**6. Stop the shop:**

<!-- run -->

```bash
kill %1
wait %1 2> /dev/null
```

## Part 2: repair

`check_site.py` starts the shop on its own and sends the requests from `shop/checks.json`. Some checks are attacks, and some make sure that the shop still works:

<!-- run -->

```bash
python check_site.py shop
```

<!-- output -->

```text
ok   the search still works
FAIL the search does not send back HTML: '&lt;script&gt;' is missing
ok   Ann sees her own booking
FAIL Ann does not see the booking of Bo: the status is 200
FAIL strangers see no booking: the status is 200
FAIL a wrong number gives a calm answer: the status is 500
FAIL a missing value gives a calm answer: the status is 500
ok   the shop leads to its own pages
FAIL the shop does not lead to other sites: the header Location contains 'outside.example'
FAIL also not with two slashes: the header Location contains 'outside.example'
FAIL the environment is not visible: the status is 200
FAIL pages limit what the browser may load: the header Content-Security-Policy should contain 'default-src'
FAIL the cookie has its flags: the header Set-Cookie should contain 'HttpOnly'
3 of 13 checks pass.
```

Repair `shop/server.py` until all 13 pass. Start with the two faults that the scanner missed. Do not change `checks.json`.

- `html.escape()` makes text harmless in a page.
- `self.user()` says who is signed in. Should a stranger learn that booking 2 exists?
- For `/leave`, a list of good pages is safer than a list of bad ones. Why does the check with two slashes exist?

<details>
<summary>One possible repair. Try for two hours first.</summary>

<!-- file: shop/server.py -->

```python
"""The small shop of the ferry company."""

import html
import json
import logging
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BOOKINGS = {
    "1": {"owner": "ann", "text": "Two adults, 14 May"},
    "2": {"owner": "bo", "text": "One car, 2 June"},
}
OWN_PAGES = {"/", "/search", "/health"}
SESSIONS = {"session-of-ann": "ann", "session-of-bo": "bo"}  # Invented, for the lab.


def page(body: str) -> str:
    return f"<!doctype html><title>Ferry shop</title><h1>Ferry shop</h1>{body}"


class Shop(BaseHTTPRequestHandler):
    server_version = "FerryShop/1.2"

    def answer(self, status: int, text: str, kind: str = "text/html", **headers: str) -> None:
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body)

    def user(self) -> str | None:
        """Who is signed in? The browser sends the cookie `session`."""
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session":
                return SESSIONS.get(value)
        return None

    def do_GET(self) -> None:
        url = urlparse(self.path)
        query = {key: values[0] for key, values in parse_qs(url.query).items()}
        try:
            self.route(url.path, query)
        except KeyError:
            self.answer(400, page("<p>Something is missing in this request.</p>"))
        except Exception:
            logging.exception("error in %s", url.path)
            self.answer(500, page("<p>Something went wrong. Please try again.</p>"))

    def route(self, path: str, query: dict[str, str]) -> None:
        if path == "/":
            links = ["/search?q=Skye", "/booking?id=1", "/api/echo?text=hello", "/leave?to=/"]
            items = "".join(f'<li><a href="{link}">{link}</a></li>' for link in links)
            self.answer(
                200, page(f"<ul>{items}</ul>"), Set_Cookie="visitor=1; HttpOnly; SameSite=Lax"
            )
        elif path == "/search":
            self.answer(200, page(f"<p>No ferry found for {html.escape(query['q'])}</p>"))
        elif path == "/booking":
            booking = BOOKINGS.get(query["id"])
            if booking is None or booking["owner"] != self.user():
                # The same answer for both, so that nobody learns which numbers exist.
                self.answer(404, page("<p>We cannot find this booking.</p>"))
            else:
                self.answer(200, page(f"<p>{html.escape(booking['text'])}</p>"))
        elif path == "/api/echo":
            self.answer(200, json.dumps({"text": query["text"]}), "application/json")
        elif path == "/leave":
            self.answer(302, "", Location=query["to"] if query["to"] in OWN_PAGES else "/")
        elif path == "/health":
            self.answer(200, "ok", "text/plain")
        else:
            self.answer(404, page("<p>This page does not exist.</p>"))

    def log_message(self, format: str, *arguments: object) -> None:
        pass


def main() -> None:
    address = (os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8015")))
    ThreadingHTTPServer(address, Shop).serve_forever()


if __name__ == "__main__":
    main()
```

</details>

<!-- run -->

```bash
python check_site.py shop | tail -n 1
```

<!-- output -->

```text
13 of 13 checks pass.
```

Run `probe.py` again. One finding remains. Write one sentence for the consultant that explains why.

## Part 3: a small image

**1. Build the image** as it is, and check it:

<!-- run: docker cosign -->

```bash
docker build --quiet --tag ferry-shop:1.0 shop > build.log 2>&1 || cat build.log
python check_image.py shop ferry-shop:1.0
```

<!-- output -->

```text
FAIL the base image is fixed by its digest: no digest in: FROM python:3.12
FAIL it does not run as root: it runs as root
FAIL no secret in the image: the image holds PAYMENT_KEY
FAIL only the files that it needs: the image holds Dockerfile, checks.json, notes.txt
FAIL no shell: an attacker finds a shell
ok   it works without write access and rights
1 of 6 checks pass.
```

For each line that fails, write down what an attacker gains from it after breaking into the shop.

**2. Write a better `Dockerfile`:**

- The base is an image without a shell: `gcr.io/distroless/python3-debian13:nonroot`. Fix it by its digest: `sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0`. Its entry point is already Python.
- Copy one file, and not the whole folder.
- Leave secrets out. A secret in an image can be read by everybody who can pull it, even if a later line deletes it.
- Name a user that is not root.

<details>
<summary>One possible Dockerfile</summary>

<!-- file: shop/Dockerfile -->

```dockerfile
# Python without a shell and without a package manager, for a user that is not root.
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0
WORKDIR /app
COPY server.py .
ENV HOST=0.0.0.0
EXPOSE 8015
USER 65532
CMD ["server.py"]
```

</details>

<!-- run: docker cosign -->

```bash
docker build --quiet --tag ferry-shop:1.0 shop > build.log 2>&1 || cat build.log
python check_image.py shop ferry-shop:1.0
```

<!-- output -->

```text
ok   the base image is fixed by its digest
ok   it does not run as root
ok   no secret in the image
ok   only the files that it needs
ok   no shell
ok   it works without write access and rights
6 of 6 checks pass.
```

The last check starts the container with `--read-only`, without capabilities, and with `no-new-privileges`. These settings belong to the **start** and not to the image. Who sets them in production? You will answer this in week 16.

## Part 4: sign and verify

**1. Start a registry** on your own computer, and push the image:

<!-- run: docker cosign -->

```bash
docker run --detach --quiet --name week15-registry --publish 127.0.0.1:5015:5000 registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586 > registry.log 2>&1 || cat registry.log
sleep 3
docker tag ferry-shop:1.0 127.0.0.1:5015/ferry-shop:1.0
docker push --quiet 127.0.0.1:5015/ferry-shop:1.0 > push.log 2>&1 || cat push.log
IMAGE=$(docker inspect --format '{{index .RepoDigests 0}}' 127.0.0.1:5015/ferry-shop:1.0)
echo "$IMAGE" | cut -d @ -f 1
```

<!-- output -->

```text
127.0.0.1:5015/ferry-shop
```

`$IMAGE` now holds the name with the **digest**, a checksum of the content. A tag such as `1.0` can be moved to other content. A digest cannot.

**2. Make a key and sign the digest.** By default, cosign writes each signature into a public log for ever. This is good for public software, and not for an exercise. An empty signing configuration keeps it private:

<!-- run: docker cosign -->

```bash
export COSIGN_PASSWORD=practice
cosign generate-key-pair 2> /dev/null
cosign signing-config create --out signing.json
cosign sign --key cosign.key --signing-config signing.json "$IMAGE" > sign.log 2>&1 || cat sign.log
check() {
  if cosign verify --key cosign.pub --rekor-threshold=0 "$1" > /dev/null 2>&1
  then echo "good signature"
  else echo "NO GOOD SIGNATURE"
  fi
}
check "$IMAGE"
```

<!-- output -->

```text
good signature
```

**3. Now be the attacker.** You can write to the registry, but you do not have the key. Replace version 1.0 with your own image:

<!-- run: docker cosign -->

```bash
docker build --quiet --label changed=yes --tag 127.0.0.1:5015/ferry-shop:1.0 shop > build.log 2>&1 || cat build.log
docker push --quiet 127.0.0.1:5015/ferry-shop:1.0 > push.log 2>&1 || cat push.log
check 127.0.0.1:5015/ferry-shop:1.0
check "$IMAGE"
```

<!-- output -->

```text
NO GOOD SIGNATURE
good signature
```

**Answer in your notes:**

- Somebody deploys `ferry-shop:1.0` without checking. What do they get?
- Who must run the check, and when? What happens if it is only in the pipeline that builds the image?
- What does a good signature **not** tell you about the image?

## Part 5: scan with ZAP

[ZAP](https://www.zaproxy.org/docs/docker/baseline-scan/) is a complete scanner. Its baseline scan follows links and looks at the answers, and it does not attack. The shop and the scanner get a small network of their own, so nothing else can be reached by mistake:

<!-- run: docker cosign -->

```bash
docker network create week15 > /dev/null
docker run --detach --name week15-shop --network week15 --read-only --cap-drop ALL ferry-shop:1.0 > /dev/null
docker run --rm --network week15 ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c \
  zap-baseline.py -t http://week15-shop:8015 -I > zap.log 2>&1
grep -E '^(FAIL|WARN)-NEW' zap.log | cut -d '[' -f 1 | sort
grep -c '^PASS' zap.log | awk '{ print ($1 > 30) ? "many rules passed" : "ZAP did not run" }'
```

Your list depends on the rules that ZAP downloads, so it has no expected output here. Choose two warnings, look them up in the [list of alerts](https://www.zaproxy.org/docs/alerts/), and decide: true, false, or true and not important?

The first download is larger than one gigabyte.

## Clean up

<!-- run: docker cosign -->

```bash
docker rm --force week15-registry week15-shop > /dev/null
docker network rm week15 > /dev/null
docker ps --all --filter name=week15 --format '{{.Names}}' | wc -l
```

<!-- output -->

```text
0
```

You can also remove the images with `docker image rm`. Delete `cosign.key`. To begin again, run `git restore shop`.

## Evidence to keep

- Your list of confirmed, false and missed findings, with a sentence for each
- Your repaired shop and the output of `check_site.py`
- Your `Dockerfile` and the output of `check_image.py`
- Your notes on signatures, and on two warnings of ZAP

## Further challenges

- Teach `probe.py` to look at the `Content-Type`. Does it still find the search page? Could it now miss something?
- Scan both images for known vulnerabilities with a scanner of your choice, in a fixed version. How many packages does each hold?
- Read about [artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations). What do they say that a simple signature does not?
