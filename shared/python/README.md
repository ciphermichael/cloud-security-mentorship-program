# academy-common

The Python package shared by academy projects. It exists so that every tool reports results in the same way.

| Module | Provides |
| --- | --- |
| `findings` | `Finding`, `Status`, `Severity` and `summarise` |
| `reporting` | JSON, Markdown, HTML and console output |
| `aws` | Session creation and error helpers |
| `kql` | A small KQL runner for local files, used from week 10 |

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

## The KQL runner

`python -m academy_common.kql rule.kql --data FOLDER --now TIME` runs a query on JSON Lines files. It refuses anything that it does not support, so that it never gives a wrong answer in silence.

| Kind | Supported |
| --- | --- |
| Operators | `where`, `extend`, `project`, `project-away`, `summarize`, `join` (`inner`, `leftouter`, `leftanti`, `leftsemi`), `distinct`, `sort`, `top`, `take`, `count`, `let` |
| Comparisons | `==`, `!=`, `=~`, `!~`, `<`, `>`, `in`, `has`, `has_any`, `contains`, `startswith`, `endswith` and their opposites, `between` |
| Aggregates | `count`, `countif`, `dcount`, `dcountif`, `sum`, `sumif`, `min`, `max`, `avg`, `make_set`, `make_set_if`, `make_list`, `arg_max`, `arg_min` |
| Functions | `ago`, `now`, `bin`, `case`, `iff`, `isempty`, `isnull`, `tostring`, `toint`, `parse_json`, `extract`, `split`, `strcat`, `datetime_diff`, `hourofday`, `ingestion_time` and others listed in `kql.py` |

It differs from the real service: `dcount` is exact, `join` needs a kind, and the order of rows without `sort` is the order in the file. CI also checks every `.kql` file with Microsoft's own parser. See `scripts/kql-check`.

## Limits

The score counts every check equally. It shows progress over time, and it is not a measure of risk.
