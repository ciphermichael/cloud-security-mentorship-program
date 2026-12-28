"""Stop if a file holds something that looks like an AWS access key. A toy, for this lab."""

import re
import sys
from pathlib import Path

KEY = re.compile(r"\bAKIA[A-Z0-9]{16}\b")
found = [p for p in Path().rglob("*.py") if KEY.search(p.read_text(encoding="utf-8"))]
for path in found:
    print(f"possible access key in {path}")
sys.exit(1 if found else 0)
