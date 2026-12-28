"""Check rules that general linters do not cover.

    python scripts/check_repo.py              # structure and local links
    python scripts/check_repo.py --external   # external links, needs a network

Everything under legacy/ is skipped, because it has not been rebuilt.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

WEEK_FILES = (
    "README.md", "theory.md", "lab-guide.md", "assignment.md", "assessment-rubric.md",
    "knowledge-check.md", "troubleshooting.md", "resources.md",
)  # fmt: skip
MIN_CHARACTERS = 800
MATURITY = re.compile(
    r"^\*\*Maturity: (prototype|demonstration|reference|production-ready)\.\*\*", re.MULTILINE
)
# These describe the old layout or a future one, so their paths may not exist.
PLANNING = {
    "CHANGELOG.md", "docs/rebuild-progress.md", "docs/repository-audit.md",
    "docs/target-architecture.md",
}  # fmt: skip
FENCE = re.compile(r"^( *)(```+).*?^\1\2 *$", re.MULTILINE | re.DOTALL)
CODE = re.compile(r"`([^`\n]+)`")
LINK = re.compile(r"\[[^\]\n]*\]\(([^)\s]+)\)")
HEADING = re.compile(r"^#{1,6} +(.+?) *$", re.MULTILINE)
PLACEHOLDER = re.compile(r"\{\{[^}\n]*\}\}|\b(?:TODO|TBC|FIXME)\b")
REPO_PATH = re.compile(
    r"^(?:curriculum|docs|instructor|labs|projects|scripts|shared|templates|weeks)/[\w./-]+$"
)
USES = re.compile(r"^\s*(?:- )?uses:\s*(\S+)", re.MULTILINE)
SYS_PATH = re.compile(r"^\s*sys\.path\.(?:insert|append)", re.MULTILINE)
PINNED = re.compile(r"^(?:\./.+|[^@]+@[0-9a-f]{40})$")


def files(root: Path) -> list[str]:
    output = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard"],
        cwd=root, capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    return [f for f in output.splitlines() if not f.startswith("legacy/") and (root / f).exists()]


def anchors(text: str) -> set[str]:
    """Heading anchors, using GitHub's rules."""
    found: set[str] = set()
    for heading in HEADING.findall(FENCE.sub("", text)):
        plain = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading).lower()
        base = re.sub(r"[^\w\- ]", "", plain).replace(" ", "-")
        slug, count = base, 0
        while slug in found:
            count += 1
            slug = f"{base}-{count}"
        found.add(slug)
    return found


def check_links(root: Path, names: list[str]) -> Iterator[str]:
    for name in names:
        if not name.endswith(".md"):
            continue
        page = root / name
        text = page.read_text(encoding="utf-8")
        prose = FENCE.sub("", text)
        for target in LINK.findall(CODE.sub("", prose)):
            if re.match(r"[a-z]+:", target):
                continue
            path, _, anchor = target.partition("#")
            linked = (page.parent / path).resolve() if path else page
            if not linked.exists():
                yield f"{name}: broken link {target}"
            elif (
                anchor
                and linked.suffix == ".md"
                and anchor not in anchors(linked.read_text(encoding="utf-8"))
            ):
                yield f"{name}: no heading for {target}"
        if name in PLANNING:
            continue
        for value in CODE.findall(prose):
            if REPO_PATH.match(value) and not (root / value).exists():
                yield f"{name}: path does not exist: {value}"


def check_weeks(root: Path) -> Iterator[str]:
    for week in sorted((root / "weeks").glob("week-*")):
        name = week.relative_to(root)
        if not re.fullmatch(r"week-\d\d-[a-z0-9-]+", week.name):
            yield f"{name}: use the form week-NN-topic"
        for required in WEEK_FILES:
            page = week / required
            if not page.exists():
                yield f"{name}/{required}: missing"
                continue
            text = page.read_text(encoding="utf-8")
            if len(text) < MIN_CHARACTERS:
                yield f"{name}/{required}: too short to be useful"
            if found := PLACEHOLDER.search(CODE.sub("", FENCE.sub("", text))):
                yield f"{name}/{required}: placeholder left in: {found.group()}"


def check_projects(root: Path) -> Iterator[str]:
    for project in sorted(p for p in (root / "projects").glob("*") if p.is_dir()):
        name = project.relative_to(root)
        readme = project / "README.md"
        if not readme.exists() or not MATURITY.search(readme.read_text(encoding="utf-8")):
            yield f"{name}: README.md needs a maturity label"
        if not list(project.glob("tests/test_*.py")):
            yield f"{name}: no tests"


def check_workflows(root: Path) -> Iterator[str]:
    for path in sorted((root / ".github" / "workflows").glob("*.y*ml")):
        text = path.read_text(encoding="utf-8")
        name = path.relative_to(root)
        for action in USES.findall(text):
            if not PINNED.match(action):
                yield f"{name}: not pinned to a commit SHA: {action}"
        if not re.search(r"^permissions:", text, re.MULTILINE):
            yield f"{name}: no top-level permissions"


def check_files(root: Path, names: list[str]) -> Iterator[str]:
    for name in names:
        if name.endswith(".gitkeep"):
            yield f"{name}: do not commit empty folders"
        if name.endswith(".py") and SYS_PATH.search((root / name).read_text(encoding="utf-8")):
            yield f"{name}: install the package instead of editing sys.path"


def run_checks(root: Path) -> list[str]:
    names = files(root)
    return [
        *check_links(root, names),
        *check_weeks(root),
        *check_projects(root),
        *check_workflows(root),
        *check_files(root, names),
    ]


def external_links(root: Path) -> dict[str, str]:
    """Map each external URL to the first page that uses it."""
    found: dict[str, str] = {}
    for name in files(root):
        if name.endswith(".md"):
            text = CODE.sub("", FENCE.sub("", (root / name).read_text(encoding="utf-8")))
            for target in LINK.findall(text):
                # Audit links point to one commit of this repository.
                own = "/cloud-security-mentorship-program/" in target
                if target.startswith("https://") and not own:
                    found.setdefault(target.partition("#")[0], name)
    return found


def fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 link-check"})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=20) as response:  # noqa: S310  # nosec B310
            return "" if response.status < 400 else str(response.status)
    except urllib.error.HTTPError as error:
        # These mean the site refused a script, not that the page is missing.
        return "" if error.code in {401, 403, 405, 429} else str(error.code)
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        return type(error).__name__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the repository.")
    parser.add_argument("--external", action="store_true", help="check external links only")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)

    if args.external:
        links = external_links(args.root)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = zip(links.items(), pool.map(fetch, links), strict=True)
            problems = [f"{page}: {url} ({why})" for (url, page), why in results if why]
        checked = f"{len(links)} external links"
    else:
        problems = run_checks(args.root)
        checked = "repository rules"

    for problem in problems:
        print(problem)
    print(f"Checked {checked}: {len(problems)} problem(s).")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
