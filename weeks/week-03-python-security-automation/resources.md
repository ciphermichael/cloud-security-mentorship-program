# Resources

Links were checked on 28 December 2026. Start with the entries marked **Core**.

## Python

- **Core:** [The Python tutorial](https://docs.python.org/3.12/tutorial/), chapters 3 to 8
- **Core:** [`argparse` tutorial](https://docs.python.org/3.12/howto/argparse.html)
- **Core:** [Get started with pytest](https://docs.pytest.org/en/stable/getting-started.html)
- [`datetime`: aware and naive objects](https://docs.python.org/3.12/library/datetime.html#aware-and-naive-objects)
- [Security considerations in the standard library](https://docs.python.org/3.12/library/security_warnings.html)

## Working with AWS

- **Core:** [Boto3 paginators](https://docs.aws.amazon.com/boto3/latest/guide/paginators.html)
- [Boto3 retries](https://docs.aws.amazon.com/boto3/latest/guide/retries.html)
- [Timeouts, retries and backoff with jitter](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/)

## Safe code

- [OWASP: input validation cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [OWASP: command injection defence](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)

## The attack in the lab

- [MITRE ATT&CK T1110.003: password spraying](https://attack.mitre.org/techniques/T1110/003/)

## Going further

- Read [`findings.py`](../../shared/python/src/academy_common/findings.py) in the shared package. Find where it refuses to round a score up to 100%, and explain why.
- Read the tests of [project 02](../../projects/02-aws-iam-assessment/README.md). Find one for a permission that was refused.
