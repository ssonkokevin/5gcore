"""Dual UTC/EAT log timestamp formatter tests.

    py -m unittest tests.test_logging_utils
"""

import io
import logging
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from corelib.logging_utils import DualTimeFormatter, apply_dual_time  # noqa: E402

# 2026-12-12 18:38:18 UTC == 21:38:18 EAT
EPOCH = datetime(2026, 12, 12, 18, 38, 18, tzinfo=timezone.utc).timestamp()


def make_record():
    record = logging.LogRecord(
        "test.logger", logging.INFO, __file__, 1, "hello", None, None
    )
    record.created = EPOCH
    return record


class DualTimeFormatterTests(unittest.TestCase):
    def test_prints_utc_and_eat_three_hours_ahead(self):
        formatter = DualTimeFormatter("%(asctime)s %(name)s %(message)s")
        text = formatter.format(make_record())
        self.assertIn(
            "2026-12-12 21:38:18,000000 EAT / 2026-12-12 18:38:18,000000 UTC", text
        )
        self.assertIn("test.logger", text)
        self.assertIn("hello", text)

    def test_apply_preserves_existing_format_string(self):
        root = logging.getLogger()
        saved = root.handlers[:]
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(message)s")
        )
        root.handlers = [handler]
        try:
            apply_dual_time()
            self.assertIsInstance(handler.formatter, DualTimeFormatter)
            self.assertEqual(
                handler.formatter._fmt, "%(asctime)s %(levelname)s %(message)s"
            )
        finally:
            root.handlers = saved

    def test_apply_adds_asctime_when_format_has_none(self):
        root = logging.getLogger()
        saved = root.handlers[:]
        handler = logging.StreamHandler(io.StringIO())
        handler.setFormatter(logging.Formatter("%(message)s"))
        root.handlers = [handler]
        try:
            apply_dual_time()
            text = handler.formatter.format(make_record())
            self.assertIn(" EAT / ", text)
            self.assertIn(" UTC ", text)
            self.assertTrue(text.endswith("hello"))
        finally:
            root.handlers = saved


if __name__ == "__main__":
    unittest.main()
