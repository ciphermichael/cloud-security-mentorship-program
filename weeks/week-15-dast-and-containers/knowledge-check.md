# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** A friend asks you to scan the website of their employer. What do you need first?

- A. A good scanner
- B. A written permission from the owner of the system
- C. The friend's password
- D. Nothing, because the website is public

**2.** A signed-in patient changes `id=501` to `id=502` and reads another person's letter. What is this fault called?

- A. Cross-site scripting
- B. Broken access control
- C. Open redirect
- D. A missing header

**3.** A scanner's mark comes back unchanged in an answer of the type `application/json`. What do you do?

- A. Report it as high
- B. Check how the browser handles it, and then decide
- C. Ignore all findings of this scanner
- D. Turn off JSON

**4.** An early line in a Dockerfile copies a password file, and a later line deletes it. Who can read it?

- A. Nobody
- B. Everybody who can pull the image
- C. Only root
- D. Only the person who built the image

**5.** What does `cosign verify` with a good key prove?

- A. The image has no vulnerabilities
- B. The holder of the key signed this content
- C. The source was reviewed
- D. The image comes from Docker Hub

## Short answers

**6.** Why is a digest better than a tag for a deployment, and what is its disadvantage?

**7.** Why can "404" be a better answer than "403"?

## Scenarios

**8.** The supplier's report shows three low findings on five pages. The portal has forty pages, and most need a login. What do you answer?

**9.** A developer wants a shell in the production image "for emergencies". What do you propose?

## Troubleshooting

**10.** The container starts on your computer, but with `--read-only` it stops at once. Name three things to check.

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **B.** Your friend is probably not the owner. The permission also says what, when and how.
2. **B.** The program checked the sign-in and not the owner of the letter.
3. **B.** With the right type and `nosniff`, the browser shows it as text. Write down the reason for your decision.
4. **B.** Each line makes a layer, and the earlier layer keeps the file. Treat the password as stolen.
5. **B.** It says who, and that nothing has changed since then.
6. A digest names exactly one content, and nobody can move it. The disadvantage is that it also stands still when there are security updates, so you need a routine for new digests.
7. It does not tell a stranger that the thing exists. Otherwise they can find out all valid numbers.
8. The scan covered only a small part, and without a login it saw none of the pages with letters. Ask for a test with two patients and one member of staff, and a list of the pages that were reached.
9. Leave it out. For emergencies use a debug container that is started beside it, with approval and a log entry, or a copy in a test system. Good logs help more than a shell.
10. Whether the program writes temporary files or logs into its own folder. Whether it wants to write a cache, such as `__pycache__`. Whether it needs one small writable place, which you can give it with `--tmpfs /tmp`. The logs of the container name the path.

</details>
