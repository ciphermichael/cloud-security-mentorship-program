# Contributing

Corrections, tests and new material are welcome. For anything larger than a small fix, open an issue first so that we can agree on the approach.

## Set up

You need Python 3.12, Git and Terraform 1.11 or later.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.lock
python -m pip install --no-deps --no-build-isolation -e shared/python -e projects/02-aws-iam-assessment
```

## Check your work

Run these before you open a pull request. CI runs them too.

```bash
ruff check .
ruff format --check .
python -m pytest  # also needs curl, openssl, tcpdump, terraform and the scanners below
bandit -q -ll -r shared projects labs scripts -x '*/tests/*,*/week-14-scanning/app/*,*/week-14-scanning/rules/*,*/week-14-scanning/assignment/*'
pymarkdown --config pyproject.toml scan -r -e legacy -e .github -e .venv -e .venv-scanners .
python scripts/check_repo.py
```

The guides for weeks 13 and 14 need the scanners. They have an environment of their own, because their packages would disturb the others:

```bash
python3.12 -m venv .venv-scanners
.venv-scanners/bin/python -m pip install --require-hashes -r requirements-scanners.lock
export PATH="$PATH:$PWD/.venv-scanners/bin"
```

Some steps in weeks 15 and 16 need Docker, cosign, Conftest, Checkov, kind or kubectl. The tests skip a step if its tools are missing on your computer. CI skips nothing.

If you changed a `.kql` file, also check it with Microsoft's parser. This needs Node.js 22 or later. Run it last, because the Markdown check also reads `node_modules`.

```bash
npm ci --ignore-scripts --prefix scripts/kql-check
node scripts/kql-check/check.js labs
```

## Standards

- **Content:** use the [templates](templates/README.md), British English and Entra ID, not Azure AD. Explain why as well as how.
- **Commands:** run every command you publish and show the real output. If you could not run something, say so in the text.
- **Claims:** cite an official source for vendor behaviour. Never invent results or call something production-ready without the evidence in the [maturity labels](docs/target-architecture.md#maturity-labels).
- **Code:** add tests for the pass, fail and error cases. Unknown must never be reported as safe.
- **Automation that changes a system:** follow the [safety rules](docs/target-architecture.md#safety).
- **Actions and packages:** pin actions to a full commit SHA and packages to hashes.
- **Assignment solutions:** do not post them in issues or pull requests.

`legacy/` holds old material. Do not improve it in place. Rebuild it in its new home instead.

## Update dependencies

Edit `requirements-dev.in`, then regenerate the lock file with [uv](https://docs.astral.sh/uv/):

```bash
uv pip compile --universal --python-version 3.12 --generate-hashes --no-header requirements-dev.in -o requirements-dev.lock
```

## Pull requests

Keep each one to a single topic and complete the template. Report vulnerabilities through the [security policy](SECURITY.md), not a pull request.
