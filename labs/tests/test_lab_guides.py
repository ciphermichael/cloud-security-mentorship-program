"""Run the commands published in each lab guide and compare the output.

Markers in a guide, each followed by a code block:

    <!-- file: name.py -->   save the block as a file in the lab folder
    <!-- append: name.py --> add the block to the end of that file
    <!-- run -->             run the block in bash
    <!-- run: docker kind --> the same, but skip it where one of these tools is missing
    <!-- output -->          the output expected from the run block above it

A guide is run from a copy of its lab folder, in one shell session. Spacing is
ignored, because macOS and Linux tools align columns differently.
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BLOCK = re.compile(
    r"<!-- (run(?:: [\w -]+)?|output|(?:file|append): [\w./-]+) -->\s*```\w+\n(.*?)^```",
    re.DOTALL | re.M,
)
LAB = re.compile(r"<!-- lab: (labs/[\w-]+) -->")
GUIDES = [
    path
    for path in sorted(ROOT.glob("weeks/*/lab-guide.md"))
    if LAB.search(path.read_text(encoding="utf-8"))
]


# In CI this is set, so that a missing tool is an error there and not a skipped test.
REQUIRE_TOOLS = bool(os.environ.get("ACADEMY_REQUIRE_TOOLS"))


def can_run(kind):
    tools = kind.partition(": ")[2].split()
    return REQUIRE_TOOLS or all(shutil.which(tool) for tool in tools)


def words(text):
    return [line.split() for line in text.strip().splitlines()]


@pytest.mark.parametrize("guide", GUIDES, ids=lambda path: path.parent.name)
def test_published_commands_give_the_published_output(guide, tmp_path):
    text = guide.read_text(encoding="utf-8")
    lab = tmp_path / "lab"
    shutil.copytree(ROOT / LAB.search(text).group(1), lab)

    script, expected, skipped = [], {}, False
    for kind, body in BLOCK.findall(text):
        if kind.startswith("run"):
            skipped = not can_run(kind)
        if skipped and kind.startswith(("run", "output")):
            continue
        if kind.startswith("run"):
            script.append(f"echo '@@{len(script)}@@'\n{body}")
        elif kind == "output":
            expected[len(script) - 1] = body
        else:
            # Written when the learner reaches this point, not before.
            action, name = kind.split(": ")
            redirect = ">>" if action == "append" else ">"
            source = tmp_path / f"block{len(script)}"
            source.write_text(body, encoding="utf-8")
            script.append(f"echo '@@{len(script)}@@'\ncat '{source}' {redirect} '{lab / name}'")

    environment = {
        "HOME": str(tmp_path),
        "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
        # Keep the provider cache and version manager settings, if there are any.
        **{k: v for k, v in os.environ.items() if k.startswith(("TF_PLUGIN_CACHE", "TFENV_"))},
    }
    run = subprocess.run(  # noqa: S603 - runs our own published commands
        ["bash", "-c", "exec 2>&1\n" + "\n".join(script)],  # noqa: S607
        cwd=lab, env=environment, stdout=subprocess.PIPE, text=True, timeout=600, check=False,
    )  # fmt: skip
    parts = re.split(r"^@@(\d+)@@\n", run.stdout, flags=re.M)
    actual = dict(zip(map(int, parts[1::2]), parts[2::2], strict=True))
    assert expected, "the guide has no checked output"
    for number, body in expected.items():
        assert words(actual[number]) == words(body), script[number]
