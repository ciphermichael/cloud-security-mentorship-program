"""Pretend to deploy. It needs credentials, as a real deployment would."""

import os
import sys
from pathlib import Path

if not (os.environ.get("AWS_SESSION_TOKEN") or os.environ.get("AWS_ACCESS_KEY_ID")):
    sys.exit("no AWS credentials")
Path(os.environ["DEPLOYED"]).write_text("yes", encoding="utf-8")
