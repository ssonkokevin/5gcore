import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from corelib.pfcp import (  # noqa: E402
    PFCPError,
    decode_f_seid,
    decode_header,
    decode_ies,
    encode_f_seid,
    encode_header,
    encode_ie,
    encode_network_instance,
    encode_node_id_fqdn,
    has_accepted_cause,
)
from smf.src.smf_server import PFCPClient  # noqa: E402


class PFCPHeaderTests(unittest.TestCase):
    def test_node_related_message_uses_eight_octet_header(self):
        header = encode_header(5, 0x010203, payload_length=3)
        self.assertEqual(header.hex(), "2005000701020300")
        self.assertEqual(
            decode_header(header + b"abc"),
            {
                "message_type": 5,
                "seid": None,
                "sequence": 0x010203,
                "header_length": 8,
            },
        )

    def test_session_message_has_seid_flag_and_sixteen_octet_header(self):
        header = encode_header(50, 0x010203, payload_length=3, seid=0)
        self.assertEqual(header.hex(), "2132000f000000000000000001020300")
        self.assertEqual(
            decode_header(header + b"abc"),
            {
                "message_type": 50,
                "seid": 0,
                "sequence": 0x010203,
                "header_length": 16,
            },
        )

    def test_header_rejects_mismatched_message_length(self):
        with self.assertRaises(PFCPError):
            decode_header(bytes.fromhex("2005000801020300"))

    def test_header_rejects_sequence_overflow(self):
        with self.assertRaises(PFCPError):
            encode_header(5, 0x1000000, payload_length=0)


class PFCPInformationElementTests(unittest.TestCase):
    def test_ie_includes_instance_octet_and_round_trips(self):
        encoded = encode_ie(60, b"\x02\x03smf", instance=3)
        self.assertEqual(encoded.hex(), "003c0005030203736d66")
        self.assertEqual(
            decode_ies(encoded),
            [{"type": 60, "instance": 3, "data": b"\x02\x03smf"}],
        )

    def test_decode_rejects_truncated_ie(self):
        with self.assertRaises(PFCPError):
            decode_ies(bytes.fromhex("003c000503"))

    def test_node_id_fqdn_uses_dns_label_encoding(self):
        self.assertEqual(
            encode_node_id_fqdn("smf.example.com"),
            b"\x02\x03smf\x07example\x03com",
        )

    def test_f_seid_carries_flags_seid_and_ipv4(self):
        encoded = encode_f_seid(0x0102030405060708, "192.0.2.1")
        self.assertEqual(
            encoded,
            bytes.fromhex("020102030405060708c0000201"),
        )
        self.assertEqual(decode_f_seid(encoded), 0x0102030405060708)

    def test_f_seid_rejects_missing_address(self):
        with self.assertRaises(PFCPError):
            decode_f_seid(bytes.fromhex("000102030405060708"))

    def test_pfcp_response_cause_must_be_request_accepted(self):
        self.assertTrue(has_accepted_cause(encode_ie(19, b"\x01")))
        self.assertFalse(has_accepted_cause(encode_ie(19, b"\x02")))

    def test_node_id_rejects_empty_dns_labels(self):
        with self.assertRaises(PFCPError):
            encode_node_id_fqdn("smf..example.com")

    def test_network_instance_uses_apn_label_encoding(self):
        self.assertEqual(
            encode_network_instance("internet.example"),
            b"\x08internet\x07example",
        )
        with self.assertRaises(PFCPError):
            encode_network_instance("internet..example")


class PFCPClientTests(unittest.TestCase):
    class Socket:
        def __init__(self, cause=b"\x01"):
            self.sent = None
            self.cause = cause

        def getsockname(self):
            return ("192.0.2.10", 12345)

        def send(self, message):
            self.sent = message

        def recv(self, _size):
            request_header = decode_header(self.sent)
            if request_header["message_type"] == 5:
                response_body = encode_ie(19, self.cause)
                return encode_header(6, request_header["sequence"], len(response_body)) + response_body
            request_ies = decode_ies(self.sent[request_header["header_length"]:])
            cp_f_seid = next(ie["data"] for ie in request_ies if ie["type"] == 57)
            response_body = encode_ie(19, self.cause) + encode_ie(
                57, encode_f_seid(0x1020304050607080, "192.0.2.20")
            )
            return encode_header(
                51, request_header["sequence"], len(response_body), seid=int.from_bytes(cp_f_seid[1:9], "big")
            ) + response_body

    def test_association_setup_uses_node_header_and_node_id(self):
        client = PFCPClient({})
        sock = self.Socket()
        client._get_socket = lambda _ip, _port: sock

        self.assertTrue(client.association_setup("192.0.2.20", 8805))

        request_header = decode_header(sock.sent)
        self.assertEqual(request_header["message_type"], 5)
        self.assertIsNone(request_header["seid"])
        request_ies = decode_ies(sock.sent[request_header["header_length"]:])
        self.assertEqual(request_ies[0]["type"], 60)
        self.assertEqual(request_ies[0]["data"], b"\x02\x03smf\x04core\x05local")
        self.assertTrue(client.associations["192.0.2.20"]["established"])

    def test_session_establishment_uses_pfcp_header_and_captures_up_f_seid(self):
        client = PFCPClient({})
        sock = self.Socket()
        client._get_socket = lambda _ip, _port: sock
        context = SimpleNamespace(
            cp_f_seid=0,
            up_f_seid=0,
            qos_flows=[],
            pcc_rules={},
            ue_ipv4="10.60.0.2",
            dnn="internet",
            pdr_counter=1,
            far_counter=1,
            qer_counter=1,
            urr_counter=0,
            session_ambr={},
            charging_id=None,
        )

        success, response = client.session_establishment("192.0.2.20", 8805, context)

        self.assertTrue(success)
        self.assertEqual(response["up_f_seid"], 0x1020304050607080)
        self.assertEqual(context.up_f_seid, 0x1020304050607080)
        request_header = decode_header(sock.sent)
        self.assertEqual(request_header["message_type"], 50)
        self.assertEqual(request_header["seid"], 0)
        request_ies = decode_ies(sock.sent[request_header["header_length"]:])
        self.assertEqual([ie["type"] for ie in request_ies[:2]], [60, 57])
        self.assertEqual(request_ies[0]["data"], b"\x02\x03smf\x04core\x05local")
        self.assertEqual(request_ies[1]["data"][0], 0x02)
        self.assertEqual(request_ies[1]["data"][9:], bytes.fromhex("c000020a"))

    def test_rejected_session_establishment_does_not_create_context(self):
        client = PFCPClient({})
        sock = self.Socket(cause=b"\x02")
        client._get_socket = lambda _ip, _port: sock
        context = SimpleNamespace(
            cp_f_seid=0,
            up_f_seid=0,
            qos_flows=[],
            pcc_rules={},
            ue_ipv4="10.60.0.2",
            dnn="internet",
            pdr_counter=1,
            far_counter=1,
            qer_counter=1,
            urr_counter=0,
            session_ambr={},
            charging_id=None,
        )

        success, response = client.session_establishment("192.0.2.20", 8805, context)

        self.assertFalse(success)
        self.assertEqual(response, {})
        self.assertEqual(context.up_f_seid, 0)


if __name__ == "__main__":
    unittest.main()
