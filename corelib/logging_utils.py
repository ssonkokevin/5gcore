"""Shared logging helpers.

DualTimeFormatter prints every timestamp twice, as EAT (UTC+3, primary
for East Africa operators) and as UTC (correlation reference), so VM
logs are readable in local wall-clock time. apply_dual_time() retrofits
it onto the root handlers a service has already configured via
logging.basicConfig, preserving each service's existing format string
(and adding %(asctime)s if the format had none).
"""

import logging
from datetime import datetime, timedelta, timezone

EAT_OFFSET = timedelta(hours=3)
DEFAULT_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"


class DualTimeFormatter(logging.Formatter):
    def formatTime(self, record, datefmt=None):
        fmt = datefmt or self.datefmt or "%Y-%m-%d %H:%M:%S,%f"
        utc = datetime.fromtimestamp(record.created, tz=timezone.utc)
        eat = utc + EAT_OFFSET
        return f"{eat.strftime(fmt)} EAT / {utc.strftime(fmt)} UTC"


def apply_dual_time() -> None:
    """Swap the formatter of every root handler for DualTimeFormatter."""
    for handler in logging.getLogger().handlers:
        fmt = handler.formatter._fmt if handler.formatter else DEFAULT_FORMAT
        if "%(asctime)s" not in fmt:
            fmt = "%(asctime)s " + fmt
        handler.setFormatter(DualTimeFormatter(fmt=fmt))
