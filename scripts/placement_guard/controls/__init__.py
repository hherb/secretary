"""The `--self-test` fixture tables.

Split by polarity across two modules so neither passes the 500-line
convention (#506). `selftest`'s label-uniqueness check reads every `.py`
file in this directory, so a control table moved to a new module here is
still counted.
"""

from .control import Control
from .negative import NEGATIVE_CONTROLS
from .positive import POSITIVE_CONTROLS

__all__ = ["Control", "NEGATIVE_CONTROLS", "POSITIVE_CONTROLS"]
