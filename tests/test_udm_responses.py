"""UDM response-model regressions (VM 500s on subscriber endpoints).

    python -m unittest tests.test_udm_responses

Root causes covered:
  * MySQL datetime values rejected by ``created_at: str`` response
    fields (ResponseValidationError -> HTTP 500 on GET /subscribers
    and PUT /subscribers/{imsi}/5g-subscription).
  * Create/update handlers returning plain-cursor TUPLES where the
    response model needs a dict (HTTP 500 on POST/PUT apn-profiles
    and sibling endpoints).
"""

import sys
import unittest
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from udm.src.udm_server import (  # noqa: E402
    APNProfileResponse,
    FiveGSubscriptionResponse,
    SubscriberResponse,
)

TS = datetime(2026, 12, 12, 15, 11, 41)


class UDMResponseModelTests(unittest.TestCase):
    def test_subscriber_response_accepts_mysql_datetime(self):
        row = {"imsi": "001010000000191", "created_at": TS, "updated_at": TS}
        response = SubscriberResponse.model_validate(row)
        self.assertEqual(response.imsi, "001010000000191")
        payload = response.model_dump(mode="json")
        self.assertIn("2026-12-12T15:11:41", payload["created_at"])

    def test_5g_subscription_response_accepts_mysql_datetime(self):
        row = {"imsi": "001010000000191", "created_at": TS, "updated_at": TS}
        response = FiveGSubscriptionResponse.model_validate(row)
        self.assertEqual(response.imsi, "001010000000191")
        payload = response.model_dump(mode="json")
        self.assertIn("2026-12-12T15:11:41", payload["updated_at"])

    def test_apn_profile_response_accepts_dict_row_with_datetime(self):
        row = {
            "id": 1,
            "imsi": "001010000000191",
            "apn": "internet",
            "created_at": TS,
            "updated_at": TS,
        }
        response = APNProfileResponse.model_validate(row)
        self.assertEqual(response.apn, "internet")
        payload = response.model_dump(mode="json")
        self.assertIn("2026-12-12T15:11:41", payload["created_at"])


if __name__ == "__main__":
    unittest.main()
