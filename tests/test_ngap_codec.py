"""NGAP APER codec and NG Setup procedure tests."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lib.codecs import ngap  # noqa: E402


NG_SETUP_REQUEST = bytes.fromhex(
    "00150025000003001b00080000f11000048d140066000d00000000010000f110"
    "000000080015400140"
)


class NGSetup(unittest.TestCase):
    def test_plmn_identity_encodes_two_and_three_digit_mncs(self):
        self.assertEqual(ngap.plmn_identity("001", "01"), b"\x00\xf1\x10")
        self.assertEqual(ngap.plmn_identity("641", "020"), b"\x46\x01\x20")

    def test_request_is_decoded_and_returns_the_required_response_ies(self):
        config = ngap.NGSetupConfig(plmn=b"\x00\xf1\x10")
        response = ngap.parse(ngap.handle_ng_setup_request(NG_SETUP_REQUEST, config))

        self.assertEqual(response.kind, ngap.SUCCESSFUL)
        self.assertEqual(response.procedure, ngap.PROC_NG_SETUP)
        self.assertEqual(response.name, "NGSetupResponse")
        self.assertEqual(response.ie("AMFName"), "hamiltel-amf")
        self.assertEqual(response.ie("RelativeAMFCapacity"), 255)
        self.assertEqual(response.ie("ServedGUAMIList")[0]["gUAMI"], {
            "pLMNIdentity": b"\x00\xf1\x10",
            "aMFRegionID": (1, 8),
            "aMFSetID": (1, 10),
            "aMFPointer": (0, 6),
        })
        self.assertEqual(response.ie("PLMNSupportList")[0]["sliceSupportList"], [
            {"s-NSSAI": {"sST": b"\x01"}},
        ])

    def test_unsupported_plmn_returns_ng_setup_failure(self):
        config = ngap.NGSetupConfig(plmn=b"\x46\x01\x20")
        response = ngap.parse(ngap.handle_ng_setup_request(NG_SETUP_REQUEST, config))

        self.assertEqual(response.kind, ngap.UNSUCCESSFUL)
        self.assertEqual(response.name, "NGSetupFailure")
        self.assertEqual(response.ie("Cause"), ("misc", "unknown-PLMN-or-SNPN"))

    def test_malformed_input_and_invalid_configuration_fail_explicitly(self):
        with self.assertRaises(ngap.NgapError):
            ngap.parse(b"")
        with self.assertRaises(ngap.NgapError):
            ngap.NGSetupConfig(plmn=b"\x00\x01")
        with self.assertRaises(ngap.NgapError):
            ngap.plmn_identity("01", "01")


if __name__ == "__main__":
    unittest.main(verbosity=2)
