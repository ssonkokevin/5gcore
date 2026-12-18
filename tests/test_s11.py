"""S11 GTPv2-C codec tests (TS 29.274)."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "mme" / "src"))

from s11 import (  # noqa: E402
    Gtpv2cMessage, Gtpv2cHeader,
    MSG_CREATE_SESSION_REQUEST, MSG_CREATE_SESSION_RESPONSE,
    MSG_MODIFY_BEARER_REQUEST, MSG_MODIFY_BEARER_RESPONSE,
    MSG_DELETE_SESSION_REQUEST, MSG_DELETE_SESSION_RESPONSE,
    MSG_ECHO_REQUEST, MSG_ECHO_RESPONSE,
    decode_header, decode_message, decode_ies,
    imsi_ie, decode_imsi, cause_ie, fteid_ie,
    apn_ie, selection_mode_ie, rat_type_ie, pdn_address_ie,
    bearer_context_ie, apn_ambr_ie, charging_characteristics_ie,
    ue_time_zone_ie, find_ie, find_ie_all,
    create_session_request, create_session_response,
    echo_request, echo_response,
    IE_IMSI, IE_CAUSE, IE_F_TEID, IE_PDN_ADDRESS, IE_APN,
    IE_SELECTION_MODE, IE_RAT_TYPE, IE_BEARER_CONTEXT,
    IE_CHARGING_CHARACTERISTICS, IE_APN_AMBR, IE_UE_TIME_ZONE,
    CAUSE_REQUEST_ACCEPTED,
)


class HeaderCodec(unittest.TestCase):
    def test_round_trip_with_teid_and_sequence(self):
        header = Gtpv2cHeader(
            version=2, msg_type=32, msg_len=0,
            teid=0x1000, sequence=123,
            has_teid=True, has_sequence=True,
        )
        encoded = header.encode()
        decoded = decode_header(encoded)
        self.assertEqual(decoded.version, 2)
        self.assertEqual(decoded.msg_type, 32)
        self.assertEqual(decoded.teid, 0x1000)
        self.assertEqual(decoded.sequence, 123)
        self.assertTrue(decoded.has_teid)
        self.assertTrue(decoded.has_sequence)

    def test_round_trip_without_teid(self):
        header = Gtpv2cHeader(
            version=2, msg_type=1, msg_len=0,
            teid=None, sequence=1,
            has_teid=False, has_sequence=True,
        )
        encoded = header.encode()
        decoded = decode_header(encoded)
        self.assertIsNone(decoded.teid)
        self.assertFalse(decoded.has_teid)
        self.assertEqual(decoded.sequence, 1)


class ImsiCodec(unittest.TestCase):
    def test_imsi_round_trip_15_digits(self):
        ie = imsi_ie("001010000000191")
        self.assertEqual(decode_imsi(ie.data), "001010000000191")

    def test_imsi_round_trip_odd_digits(self):
        ie = imsi_ie("00101000000019")  # 14 digits, padded with F
        self.assertEqual(decode_imsi(ie.data), "00101000000019")

    def test_imsi_rejects_too_short(self):
        with self.assertRaises(Exception):
            imsi_ie("12345")

    def test_imsi_rejects_too_long(self):
        with self.assertRaises(Exception):
            imsi_ie("1234567890123456")


class IeCodec(unittest.TestCase):
    def test_cause_ie(self):
        ie = cause_ie(16)
        decoded = decode_ies(ie.encode())
        self.assertEqual(len(decoded), 1)
        self.assertEqual(decoded[0].type, IE_CAUSE)
        self.assertEqual(decoded[0].data[0], 16)

    def test_fteid_ie(self):
        ie = fteid_ie(0x1000, "172.30.0.2")
        decoded = decode_ies(ie.encode())
        self.assertEqual(decoded[0].type, IE_F_TEID)
        self.assertEqual(decoded[0].data[0] & 0x80, 0x80)  # IPv4 flag
        teid = int.from_bytes(decoded[0].data[1:5], "big")
        self.assertEqual(teid, 0x1000)

    def test_apn_ie(self):
        ie = apn_ie("internet")
        decoded = decode_ies(ie.encode())
        self.assertEqual(decoded[0].type, IE_APN)
        # APN IE data starts with a length prefix byte
        self.assertEqual(decoded[0].data[1:], b"internet")

    def test_pdn_address_ie(self):
        ie = pdn_address_ie("10.60.0.2")
        decoded = decode_ies(ie.encode())
        self.assertEqual(decoded[0].type, IE_PDN_ADDRESS)
        self.assertEqual(decoded[0].data[1:], bytes([10, 60, 0, 2]))


class MessageCodec(unittest.TestCase):
    def test_create_session_request_round_trip(self):
        msg = create_session_request(
            imsi="001010000000191", apn="internet", rat_type=6, sequence=42)
        encoded = msg.encode()
        decoded = decode_message(encoded)
        self.assertEqual(decoded.header.msg_type, MSG_CREATE_SESSION_REQUEST)
        self.assertEqual(decoded.header.sequence, 42)
        self.assertFalse(decoded.header.has_teid)
        imsi_ie_val = find_ie(decoded, IE_IMSI)
        self.assertIsNotNone(imsi_ie_val)
        self.assertEqual(decode_imsi(imsi_ie_val.data), "001010000000191")

    def test_create_session_response_round_trip(self):
        msg = create_session_response(
            cause=CAUSE_REQUEST_ACCEPTED, seq=42, teid=0x2000,
            pgw_fteid_teid=0x3000, pgw_fteid_ip="172.30.0.30",
            sgw_fteid_teid=0x2000, sgw_fteid_ip="172.30.0.2",
            pdn_ipv4="10.60.0.2", apn_ambr_ul=10_000_000,
            apn_ambr_dl=10_000_000,
        )
        encoded = msg.encode()
        decoded = decode_message(encoded)
        self.assertEqual(decoded.header.msg_type, MSG_CREATE_SESSION_RESPONSE)
        self.assertEqual(decoded.header.teid, 0x2000)
        self.assertEqual(decoded.header.sequence, 42)
        cause_ie_val = find_ie(decoded, IE_CAUSE)
        self.assertEqual(cause_ie_val.data[0], CAUSE_REQUEST_ACCEPTED)
        fteid_ie_val = find_ie(decoded, IE_F_TEID)
        self.assertIsNotNone(fteid_ie_val)

    def test_echo_round_trip(self):
        msg = echo_request(sequence=7)
        encoded = msg.encode()
        decoded = decode_message(encoded)
        self.assertEqual(decoded.header.msg_type, MSG_ECHO_REQUEST)
        self.assertEqual(decoded.header.sequence, 7)

        resp = echo_response(sequence=7)
        encoded_resp = resp.encode()
        decoded_resp = decode_message(encoded_resp)
        self.assertEqual(decoded_resp.header.msg_type, MSG_ECHO_RESPONSE)
        self.assertEqual(decoded_resp.header.sequence, 7)


class FindIe(unittest.TestCase):
    def test_find_ie_all(self):
        msg = create_session_request(
            imsi="001010000000191", apn="internet", sequence=1)
        ies = find_ie_all(msg, IE_IMSI)
        self.assertEqual(len(ies), 1)


if __name__ == "__main__":
    unittest.main()
