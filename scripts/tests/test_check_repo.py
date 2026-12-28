import importlib.util
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "check_repo.py"
spec = importlib.util.spec_from_file_location("check_repo", SCRIPT)
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

SHA = "a" * 40


@pytest.fixture
def repo(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)

    def write(name, text):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    week = "weeks/week-01-linux"
    for name in check.WEEK_FILES:
        write(f"{week}/{name}", "# Title\n\n" + "Useful text. " * 80)
    write("projects/01-tool/README.md", "# Tool\n\n**Maturity: prototype.** Early.\n")
    write("projects/01-tool/tests/test_tool.py", "")
    write(
        ".github/workflows/ci.yml",
        f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: a/b@{SHA}\n",
    )
    return tmp_path, write


def test_good_repository_has_no_problems(repo):
    assert check.run_checks(repo[0]) == []


@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        ("docs/a.md", "[x](missing.md)", "broken link"),
        ("docs/a.md", "# One\n\n[x](#two)", "no heading"),
        ("docs/a.md", "See `projects/99-none/x.py`.", "path does not exist"),
        ("weeks/week-01-linux/theory.md", "short", "too short"),
        ("weeks/week-01-linux/theory.md", "{{Add text here}}" * 80, "placeholder"),
        ("weeks/week-02/README.md", "x", "week-NN-topic"),
        ("projects/01-tool/README.md", "# Tool", "maturity label"),
        ("projects/02-new/README.md", "**Maturity: reference.**", "no tests"),
        (".github/workflows/b.yml", "permissions: {}\nuses: a/b@v1", "not pinned"),
        (".github/workflows/b.yml", "on: push", "no top-level permissions"),
        ("labs/x/.gitkeep", "", "empty folders"),
        ("labs/x/a.py", "import sys\nsys.path.insert(0, '.')", "sys.path"),
    ],
)
def test_each_rule_finds_its_problem(repo, name, text, expected):
    root, write = repo
    write(name, text)
    assert any(expected in problem for problem in check.run_checks(root))


def test_legacy_and_code_blocks_are_ignored(repo):
    root, write = repo
    write("legacy/a.md", "[x](missing.md)")
    write("docs/a.md", "```text\n[x](missing.md)\n```\n\n`[y](missing.md)`\n")
    assert check.run_checks(root) == []


def test_repeated_headings_get_numbered_anchors():
    assert check.anchors("# A b\n## A b\n### `C` & d!") == {"a-b", "a-b-1", "c--d"}
