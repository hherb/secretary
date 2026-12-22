"""The one file-writing helper every control fixture uses.

Its own module so that `controls` and `controls_rust` can both import it
without importing each other.
"""

from __future__ import annotations

import textwrap
from pathlib import Path


def _write(root: Path, rel: str, body: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(body).lstrip())
    return path
