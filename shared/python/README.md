# academy-common

The Python package shared by academy projects. It exists so that every tool reports results in the same way.

| Module | Provides |
| --- | --- |
| `findings` | `Finding`, `Status`, `Severity` and `summarise` |
| `reporting` | JSON, Markdown, HTML and console output |
| `aws` | Session creation and error helpers |

## Two rules the package enforces

1. **Unknown is not a pass.** A check returns `PASS`, `FAIL`, `ERROR` or `NOT_ASSESSED`. The score uses only `PASS` and `FAIL`. If nothing was assessed the score is `None`, and coverage is always shown beside it.
2. **Report values are untrusted.** Resource names and tags can be chosen by an attacker, so HTML and Markdown output is escaped.

## Install and test

From the repository root, in a Python 3.12 virtual environment:

```bash
python -m pip install --require-hashes -r requirements-dev.lock
python -m pip install --no-deps --no-build-isolation -e shared/python
python -m pytest shared/python
```

## Limits

The score counts every check equally. It shows progress over time, and it is not a measure of risk.
