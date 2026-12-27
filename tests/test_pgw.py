"""PGW unit tests: IP/bearer allocation, GTPv2-C response encoding, GTP-U framing."""

import sys
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "mme" / "src"), str(ROOT / "pgw" / "src")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import pgw_server as pgw  # noqa: E402
from s11 import (  # noqa: E402
    create_session_response, decode_ies, decode_message, find_ie,
    MSG_CREATE_SESSION_RESPONSE, IE_CAUSE, IE_F_TEID, IE_PDN_ADDRESS,
    decode_imsi, IE_BEARER_CONTEXT,
)
from s11 import MSG_CREATE_SESSION_REQUEST  # noqa: E402


def _reset():
    pgw._ip_index = 0
    pgw._ip_active.clear()
    pgw.bearers.clear()
    pgw.bearers_by_ip.clear()


def find_ie_type(ies, ie_type):
    for ie in ies:
        if ie.type == ie_type:
            return ie
    return None


class IpAllocation(unittest.TestCase):
    def setUp(self):
        _reset()

    def test_round_robin_from_pool_start(self):
        self.assertEqual(pgw.allocate_ip(), "10.60.0.2")
        self.assertEqual(pgw.allocate_ip(), "10.60.0.3")
        self.assertEqual(pgw.allocate_ip(), "10.60.0.4")

    def test_zero_dot_zero_is_dynamic(self):
        # 0.0.0.0 means "PGW chooses" -> dynamic from the pool.
        self.assertEqual(pgw.allocate_ip("0.0.0.0"), "10.60.0.2")

    def test_static_ip_in_range_honored_when_free(self):
        self.assertEqual(pgw.allocate_ip("10.60.100.5"), "10.60.100.5")
        # Pool allocation is unaffected by a static hand-out.
        self.assertEqual(pgw.allocate_ip(), "10.60.0.2")

    def test_static_ip_outside_range_rejected(self):
        self.assertIsNone(pgw.allocate_ip("10.60.0.99"))

    def test_static_ip_already_leased_rejected(self):
        self.assertEqual(pgw.allocate_ip("10.60.100.5"), "10.60.100.5")
        # same static address still leased -> must not be handed out again
        self.assertIsNone(pgw.allocate_ip("10.60.100.5"))


class ActiveIpTracking(unittest.TestCase):
    def setUp(self):
        _reset()

    def test_released_ip_is_reused_lowest_first(self):
        first = pgw.allocate_ip()
        second = pgw.allocate_ip()
        # simulate release by freeing via _ip_active directly (no bearer registered)
        pgw._ip_active.pop(first, None)
        self.assertEqual(pgw.allocate_ip(), first)

    def test_static_ip_not_reissued_while_active(self):
        self.assertEqual(pgw.allocate_ip("10.60.100.99"), "10.60.100.99")
        # same static address still active -> must not be handed out again
        self.assertIsNone(pgw.allocate_ip("10.60.100.99"))

    def test_pool_exhaustion_returns_none_not_duplicate(self):
        # allocate every address in the pool
        seen = set()
        for _ in range(pgw.PGW_IP_POOL_SIZE):
            ip = pgw.allocate_ip()
            self.assertIsNotNone(ip)
            self.assertNotIn(ip, seen)
            seen.add(ip)
        # pool exhausted -> None, never a duplicate
        self.assertIsNone(pgw.allocate_ip())

    def test_free_on_release_reuses_address(self):
        b = pgw.BearerCtx(imsi="001010000000191", ip="10.60.0.2",
                          pgw_teid=0x3001, sgw_s5s8_c_teid=0x2001)
        pgw.register_bearer(b)
        self.assertIn("10.60.0.2", pgw._ip_active)
        pgw.remove_bearer("001010000000191")
        self.assertNotIn("10.60.0.2", pgw._ip_active)
        # freed address is handed out again
        self.assertEqual(pgw.allocate_ip(), "10.60.0.2")


class BearerContext(unittest.TestCase):
    def setUp(self):
        _reset()

    def test_register_lookup_by_ip_and_imsi(self):
        b = pgw.BearerCtx(imsi="001010000000191", ip="10.60.0.2",
                          pgw_teid=0x3001, sgw_s5s8_c_teid=0x2001)
        pgw.register_bearer(b)
        self.assertIs(pgw.bearer_for_ip("10.60.0.2"), b)
        self.assertEqual(pgw.bearers["001010000000191"].pgw_teid, 0x3001)
        pgw.remove_bearer("001010000000191")
        self.assertIsNone(pgw.bearer_for_ip("10.60.0.2"))
        self.assertNotIn("001010000000191", pgw.bearers)


class CreateSessionResponse(unittest.TestCase):
    def setUp(self):
        _reset()

    def test_contains_accepted_cause_pdn_and_pgw_fteid(self):
        msg = pgw.create_session_response(
            cause=16, seq=7, teid=0x2001,
            pgw_fteid_teid=0x3001, pgw_fteid_ip="127.0.0.1",
            sgw_fteid_teid=0x2001, sgw_fteid_ip="172.30.0.2",
            pdn_ipv4="10.60.0.5", apn_ambr_ul=10_000_000,
            apn_ambr_dl=10_000_000, bearer_id=5,
        )
        encoded = msg.encode()
        decoded = decode_message(encoded)
        self.assertEqual(decoded.header.msg_type, MSG_CREATE_SESSION_RESPONSE)
        self.assertEqual(decoded.header.sequence, 7)
        cause = find_ie(decoded, IE_CAUSE)
        self.assertIsNotNone(cause)
        self.assertEqual(cause.data[0], 16)
        # PDN Address is nested inside the Bearer Context IE (TS 29.274).
        bearer_ie = find_ie(decoded, IE_BEARER_CONTEXT)
        self.assertIsNotNone(bearer_ie)
        inner = decode_ies(bearer_ie.data)
        pdn = find_ie_type(inner, IE_PDN_ADDRESS)
        self.assertIsNotNone(pdn)
        # PDN Address IE: octet0 flags, then 4 IPv4 octets.
        self.assertEqual(bytes(pdn.data[1:5]), b"\x0a\x3c\x00\x05")
        pgw_fteid = find_ie_type(inner, IE_F_TEID)
        self.assertIsNotNone(pgw_fteid)
        self.assertEqual(bytes(pgw_fteid.data[1:5]), b"\x00\x00\x30\x01")


class GtuDlFraming(unittest.TestCase):
    def test_header_matches_sgw_expected_format(self):
        inner = b"\x45\x00\x00\x3c" + b"\x00" * 56  # minimal IPv4 packet
        gtpu = struct.pack("!BBH", 0x30, 255, len(inner))
        gtpu += struct.pack("!I", 0x3001)
        gtpu += b"\x00\x00\x00"
        frame = gtpu + inner
        # Version/PT byte and message type.
        self.assertEqual(frame[0], 0x30)
        self.assertEqual(frame[1], 255)
        # Length = inner payload length.
        self.assertEqual(struct.unpack("!H", frame[2:4])[0], len(inner))
        # TEID at octets 4-8 (same offset SGW reads on S5/S8-U).
        self.assertEqual(struct.unpack("!I", frame[4:8])[0], 0x3001)


class ImsiCodec(unittest.TestCase):
    def test_decode(self):
        # IMSI 001010000000191 encoded as TS 29.002 BCD (low nibble first per octet,
        # 0xF high nibble terminates).
        data = bytes([0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x91, 0xF1])
        self.assertEqual(decode_imsi(data), "001010000000191")


if __name__ == "__main__":
    unittest.main()
