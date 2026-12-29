"""Registration with a 5G-GUTI: the AMF asks for the SUCI (TS 24.501 §5.4.3)."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_nodes as nodes  # noqa: E402  (sets up paths and AMF helpers)

from pycrate_asn1dir.NGAP import NGAP_PDU_Descriptions  # noqa: E402
from pycrate_mobile.TS24501_FGMM import FGMMIdentityRequest  # noqa: E402

PEER = ("192.0.2.40", 38412)
UE_CAPABILITY = bytes.fromhex("2e02f0f0")
# 11-octet 5G-GUTI: PLMN 001/01, region 1, set/pointer, TMSI
GUTI = bytes.fromhex("f200f11001004000000001")
# IMSI-format null-scheme SUCI for 001010000000191
SUCI = bytes.fromhex("0100f110f0ff00000000001019")
GUTI_REGISTRATION = (bytes.fromhex("7e004171") + len(GUTI).to_bytes(2, "big")
                     + GUTI + UE_CAPABILITY)


def initial_ue_message(nas_pdu):
    pdu = NGAP_PDU_Descriptions.NGAP_PDU
    pdu.from_aper(nodes.INITIAL_UE_MESSAGE)
    value = pdu.get_val()
    for ie in value[1]["value"][1]["protocolIEs"]:
        if ie["id"] == 38:
            ie["value"] = ("NAS-PDU", nas_pdu)
    pdu.set_val(value)
    return pdu.to_aper()


class Connection:
    peer = PEER


class Reregistration(unittest.TestCase):
    def setUp(self):
        self.mod = nodes.amf_server
        self.mod._ue_contexts.clear()
        self.addCleanup(self.mod._ue_contexts.clear)

    def context(self):
        return self.mod._ue_contexts[(repr(PEER), 1)]

    def nas_of(self, reply):
        message = nodes.ngap_codec.parse(reply)
        self.assertEqual(message.name, "DownlinkNASTransport")
        return message.ie("NAS-PDU")

    def request_identity(self, nas_pdu):
        reply = self.mod.handle_n2_pdu(initial_ue_message(nas_pdu), Connection())
        self.assertEqual(self.nas_of(reply), bytes.fromhex("7e005b01"))
        self.assertEqual(self.context().state, "identity-pending")

    def test_guti_registration_gets_identity_request_then_challenge(self):
        self.request_identity(GUTI_REGISTRATION)
        decoded = FGMMIdentityRequest()
        decoded.from_bytes(bytes.fromhex("7e005b01"))
        self.assertEqual(decoded["5GSIDType"]["5GSIDType"]["Value"].get_val(), 1)  # SUCI
        response = bytes.fromhex("7e005c") + len(SUCI).to_bytes(2, "big") + SUCI
        challenge = {"auth_context_id": "a-1", "rand": "11" * 16,
                     "autn": "22" * 16, "hxres_star": "33" * 16}
        with mock.patch.object(self.mod, "_discover_ausf_url", return_value="http://ausf.test"), \
                mock.patch.object(self.mod, "request_json",
                                  return_value=(200, challenge)) as ausf:
            reply = self.mod.handle_n2_pdu(nodes.uplink_nas_transport(
                self.context().amf_ue_ngap_id, 1, response), Connection())
        self.assertEqual(self.nas_of(reply)[:3], bytes.fromhex("7e0056"))
        self.assertEqual(ausf.call_args[0][2]["supi_or_suci"],
                         "suci-0-001-01-0-0-0-0000000191")
        self.assertEqual(self.context().state, "authentication-pending")

    def test_integrity_protected_guti_registration_is_accepted(self):
        self.request_identity(bytes.fromhex("7e01aabbccdd00") + GUTI_REGISTRATION)

    def test_wrong_answer_to_identity_request_fails(self):
        self.request_identity(GUTI_REGISTRATION)
        reply = self.mod.handle_n2_pdu(nodes.uplink_nas_transport(
            self.context().amf_ue_ngap_id, 1, bytes.fromhex("7e0043")), Connection())
        self.assertIsNone(reply)
        self.assertEqual(self.context().state, "authentication-failed")


if __name__ == "__main__":
    unittest.main()
