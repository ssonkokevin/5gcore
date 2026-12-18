"""SGW unit tests: bearer context, TEID allocation, GTP-U forwarding."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sgw" / "src"))

from sgw_server import (  # noqa: E402
    BearerContext, allocate_teid,
    GtuForwarder, bearers, bearers_lock,
)


class TeidAllocator(unittest.TestCase):
    def test_allocate_teid_returns_unique_values(self):
        seen = set()
        for _ in range(100):
            teid = allocate_teid()
            self.assertNotIn(teid, seen)
            seen.add(teid)
            self.assertTrue(1 <= teid <= 0xFFFFFFFF)


class BearerContextTest(unittest.TestCase):
    def test_bearer_context_fields(self):
        b = BearerContext(
            imsi="001010000000191",
            eps_bearer_id=5,
            enb_teid=0x1000,
            enb_ip="172.30.0.1",
            enb_port=2152,
            sgw_s1u_teid=0x2000,
            sgw_s1u_ip="172.30.0.2",
            pgw_s5s8_u_teid=0x3000,
            pgw_s5s8_u_ip="172.30.0.30",
            s11_teid=0x4000,
            s5s8_c_teid=0x5000,
            pdn_ipv4="10.60.0.2",
            apn="internet",
        )
        self.assertEqual(b.imsi, "001010000000191")
        self.assertEqual(b.pdn_ipv4, "10.60.0.2")
        self.assertEqual(b.qci, 9)


class GtuForwarderTest(unittest.TestCase):
    def test_register_and_lookup_by_enb_teid(self):
        fwd = GtuForwarder(s1u_port=2152, s5s8_u_port=2153,
                           sgw_s1u_ip="172.30.0.2",
                           sgw_s5s8_u_ip="172.30.0.3")
        b = BearerContext(
            imsi="001010000000191", eps_bearer_id=5,
            enb_teid=0x1000, enb_ip="172.30.0.1", enb_port=2152,
            sgw_s1u_teid=0x2000, sgw_s1u_ip="172.30.0.2",
            pgw_s5s8_u_teid=0x3000, pgw_s5s8_u_ip="172.30.0.30",
            s11_teid=0x4000, s5s8_c_teid=0x5000,
            pdn_ipv4="10.60.0.2", apn="internet",
        )
        fwd.register_bearer(b)
        self.assertIs(fwd._by_enb_teid[0x1000], b)
        self.assertIs(fwd._by_pgw_teid[0x3000], b)

    def test_remove_bearer(self):
        fwd = GtuForwarder(s1u_port=2152, s5s8_u_port=2153,
                           sgw_s1u_ip="172.30.0.2",
                           sgw_s5s8_u_ip="172.30.0.3")
        b = BearerContext(
            imsi="001010000000191", eps_bearer_id=5,
            enb_teid=0x1000, enb_ip="172.30.0.1", enb_port=2152,
            sgw_s1u_teid=0x2000, sgw_s1u_ip="172.30.0.2",
            pgw_s5s8_u_teid=0x3000, pgw_s5s8_u_ip="172.30.0.30",
            s11_teid=0x4000, s5s8_c_teid=0x5000,
            pdn_ipv4="10.60.0.2", apn="internet",
        )
        fwd.register_bearer(b)
        with bearers_lock:
            bearers["001010000000191"] = b
        self.assertIn(0x1000, fwd._by_enb_teid)
        fwd.remove_bearer("001010000000191")
        self.assertNotIn(0x1000, fwd._by_enb_teid)
        self.assertNotIn(0x3000, fwd._by_pgw_teid)


if __name__ == "__main__":
    unittest.main()
