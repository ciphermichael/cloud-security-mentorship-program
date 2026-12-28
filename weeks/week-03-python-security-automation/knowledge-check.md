# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** A tool has no permission to list access keys. What should it report for the key-age check?

- A. `PASS`, because it found no old keys
- B. `FAIL`, to be safe
- C. `NOT_ASSESSED`
- D. Nothing

**2.** What is `bool("false")` in Python?

- A. `False`
- B. `True`
- C. An error
- D. `None`

**3.** Which status should a client normally retry, after a delay?

- A. 400
- B. 401
- C. 403
- D. 429

**4.** Which call is unsafe with untrusted data?

- A. `json.loads(text)`
- B. `yaml.safe_load(text)`
- C. `pickle.loads(data)`
- D. `csv.reader(file)`

**5.** Why is a function with "now" as an argument easier to test?

- A. It runs faster
- B. The test can use a fixed date and always give the same result
- C. Python cannot read the clock in tests
- D. It avoids time zones

## Short answers

**6.** What is wrong with `except Exception: pass` in a security tool?

**7.** Why should results go to standard output and messages to standard error?

## Scenarios

**8.** Your spray rule reports the company's own office address every morning. What is probably happening? Give one change that helps and one that would make things worse.

**9.** A colleague's tool lists 100 storage buckets and finds no problems. The account has 240. What is the likely fault, and how should the tool have behaved?

## Troubleshooting

**10.** Your tests pass, but against the real service the tool fails with a `KeyError` for `next`. How can both be true, and what do you do?

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **C.** The check did not run. A pass would hide the gap, and a failure would claim a problem that nobody has seen.
2. **B.** Any text that is not empty counts as true. Compare the type, or accept only the JSON values `true` and `false`.
3. **D.** The service is asking you to slow down. The others will give the same answer until you change the request or the access.
4. **C.** Loading a pickle can run code chosen by whoever made it.
5. **B.** A test that reads the real clock may pass today and fail next month.
6. It hides every failure, including mistakes in your own code. The tool then looks as if it finished the work. Catch specific errors and record what was not checked.
7. The output can then be saved or passed to another program without messages mixed in, and the user still sees the errors.
8. Many staff share one public address, and several mistype a password when they arrive. A better rule compares failures with successes, or raises the limit for known shared addresses while still watching them. Ignoring the office address completely would make things worse, because an attacker inside the office network would be invisible.
9. It read only the first page. It should follow every page, and it should say how many resources it checked so that a reader can notice the gap.
10. The false API in your tests returns `next` on every page, but the real one leaves it out on the last page. The test repeats your belief, not the real behaviour. Read the documentation, use `body.get("next")`, and add a test for a page without the field.

</details>
